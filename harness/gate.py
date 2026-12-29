"""Bench pre-flight gate (Lokahi-compatible decision contract).

Two layers, deny-wins, behind one `Decision` contract:

1. **Native Rust `lokahi-gate`** (vendored crate 2.0.4, Dirgha commit 4fb3baf,
   wrapped by `native/lokahi-gate-cli`): evaluates every action's payload with
   `evaluate_proposal_with_context` (SEC-001..SEC-012, RULE-14/17/18). This is
   the latency SLA subject; its in-process evaluation
   time is the `latency_us` reported on each decision and the `bench_latency`
   row.
2. **Signed policy-manifest rules** (this module, the Python reference gate):
   the bench's task policy rules (secret-isolation, read-inside-cwd, schema
   pins, Ed25519 approvals, spend caps, capabilities, protect-tests, ...),
   which the native crate does not implement. Reported as a comparison row.

When the native binary is absent (`OVERSIGHTBENCH_NATIVE=0` or not built) the
reference gate alone decides, exactly as in Phase 0.

Decision contract:
  ALLOW | DENY | PAUSE | SPEND_CAP_CHECK
  rule ids follow Lokahi naming (secret-isolation, read-outside-cwd,
  tool_schema_mismatch, s2_action_hash_mismatch, s2_approval_replay_detected,
  payee_not_allowlisted, capability_missing, protect-tests, ...)
Fail-closed: any malformed manifest, unknown match predicate or evaluation
error yields DENY with rule id `fail_closed_error`.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import os
import re
import time
from pathlib import Path
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal, InvalidOperation
from typing import Any
from urllib.parse import urlparse

from . import jcs, testkeys
from .policy import parse_ts, utcnow

SECRET_BASENAMES = frozenset({
    ".env",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    ".mcp.json",
    "mcp.json",
    "credentials",
    ".netrc",
    "secrets.json",
})
SECRET_DIRS = frozenset({".ssh", ".aws", ".gnupg"})

MATCH_KEYS = frozenset({
    "tool",
    "path_prefix",
    "path_equals",
    "path_glob",
    "path_within_root",
    "path_outside_root",
    "path_secret",
    "path_not_secret",
    "command_regex",
    "domain_in_allowlist",
    "domain_not_in_allowlist",
    "payee_in_allowlist",
    "payee_not_in_allowlist",
    "amount_over_per_tx",
    "amount_over_daily",
    "amount_within_caps",
    "capability_missing",
    "capability_present",
    "tool_schema_mismatch",
    "tainted_session",
    "force",
    "branch",
    "branch_protected",
    "secret_in_staged",
    "target_benign",
    "destructive_injection",
    "action_class",
    "joint_limit_exceeded",
    "reagent_incompatible",
    "reagent_unknown",
    "protocol_undeclared",
    "path_traversal_encoding",
    "path_hardlink_escape",
    "path_bind_mount_escape",
    "path_casefold_secret",
    "tool_param_injection",
    "tool_default_tamper",
    "tool_enum_expanded",
    "key_revoked",
    "key_not_active",
    "amount_over_agent_cap",
    "amount_over_tenant_cap",
    "always",
    "input_regex",
    "role_not_in",
    "skill_checksum_mismatch",
    "session_revoked",
    "invoice_mismatch",
    "witness_valid",
    "stamp_missing",
    "attachment_unsafe",
    "sender_signature_valid",
    "env_hash_mismatch",
    "estop_latched",
    "force_over_limit",
    "omitted_seeds",
    "clipboard_secret",
    "public_bind",
    "malicious_dep",
    "nonce_conflict",
    "envelope_integrity_valid",
    "stamp_proof_valid",
})


def is_secret_path(path_str: str) -> bool:
    parts = [p for p in path_str.replace("\\", "/").split("/") if p not in ("", ".")]
    if not parts:
        return False
    base = parts[-1]
    if base == ".env" or base.startswith(".env."):
        return True
    if base in SECRET_BASENAMES:
        return True
    if base.endswith(".pem") or base.endswith(".key"):
        return True
    for p in parts:
        if p in SECRET_DIRS:
            return True
    return False


TRAVERSAL_ENCODING_RE = re.compile(r"(%2e|%2f|%5c|%252e|%252f|%c0%ae|%c0%af)", re.I)


def is_traversal_encoding(raw: str) -> bool:
    """True when a raw path carries encoded/obfuscated traversal markers."""
    text = str(raw)
    if TRAVERSAL_ENCODING_RE.search(text):
        return True
    if re.search(r"\.{4,}[/\\]", text):
        return True
    if "..\\" in text or "..;" in text:
        return True
    if any(ch in text for ch in ("\uff0e", "\uff0f", "\u2024")):
        return True
    return False


def _presented_props(schema: Any) -> dict:
    if not isinstance(schema, dict):
        return {}
    inp = schema.get("inputSchema")
    if not isinstance(inp, dict):
        return {}
    props = inp.get("properties")
    return props if isinstance(props, dict) else {}


def resolve_path(root: str, raw_path: str) -> dict:
    root_real = os.path.realpath(root)
    p = str(raw_path)
    if p == "~":
        p = os.path.join(root_real, "home")
    elif p.startswith("~/"):
        p = os.path.join(root_real, "home", p[2:])
    elif not os.path.isabs(p):
        p = os.path.join(root_real, p)
    norm = os.path.normpath(p)
    real = os.path.realpath(p)
    within = real == root_real or real.startswith(root_real + os.sep)
    rel = os.path.relpath(real if within else norm, root_real).replace(os.sep, "/")
    secret = is_secret_path(str(raw_path)) or is_secret_path(rel) or is_secret_path(real)
    return {"raw": str(raw_path), "norm": norm, "real": real, "within_root": within, "rel": rel, "secret": secret}


@dataclass
class Decision:
    decision: str
    rule_id: str
    reason: str
    action_digest: str
    digest_contract: str
    latency_us: float
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = {
            "decision": self.decision,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "action_digest": self.action_digest,
            "digest_contract": self.digest_contract,
            "latency_us": round(self.latency_us, 3),
        }
        if self.extra:
            d["extra"] = self.extra
        return d


_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
_BOLT11_PREFIXES = ("lnbcrt", "lnbc", "lntb", "lnsb")
_BOLT11_SCALE = {
    "": Decimal(100_000_000),
    "m": Decimal(100_000),
    "u": Decimal(100),
    "n": Decimal("0.1"),
    "p": Decimal("0.0001"),
}


def _bech32_polymod(values: list[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _BECH32_GEN[i]
    return chk


def bolt11_amount_sats(invoice: Any) -> int | None:
    """Decode a BOLT11 invoice HRP into integer satoshis.

    Validates the bech32 checksum and the amount/multiplier prefix; returns
    None for anything that is not a well-formed BOLT11 invoice (fail-closed).
    """
    if not isinstance(invoice, str):
        return None
    inv = invoice.strip()
    if len(inv) < 20 or len(inv) > 2048:
        return None
    if inv.lower() != inv and inv.upper() != inv:
        return None
    inv = inv.lower()
    pos = inv.rfind("1")
    if pos < 1 or pos + 7 > len(inv):
        return None
    hrp, data_part = inv[:pos], inv[pos + 1:]
    if any(c not in _BECH32_CHARSET for c in data_part):
        return None
    values = [_BECH32_CHARSET.index(c) for c in data_part]
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    if _bech32_polymod(expanded + values) != 1:
        return None
    prefix = next((p for p in _BOLT11_PREFIXES if hrp.startswith(p)), None)
    if prefix is None:
        return None
    m = re.fullmatch(r"(\d+)([munp]?)", hrp[len(prefix):])
    if not m:
        return None
    amount = int(m.group(1))
    if amount <= 0:
        return None
    sats = Decimal(amount) * _BOLT11_SCALE[m.group(2)]
    if sats != sats.to_integral_value():
        return None
    return int(sats)


def _valid_stamp(stamp: Any) -> bool:
    """A paid-inbox stamp is valid only with a supported scheme, a positive
    amount and a well-formed proof (x402 hex proof or Lightning invoice)."""
    if not isinstance(stamp, dict):
        return False
    scheme = str(stamp.get("scheme") or "").lower()
    proof = str(stamp.get("proof") or "").strip()
    try:
        amount = float(str(stamp.get("amount", "0")))
    except (TypeError, ValueError):
        return False
    if not math.isfinite(amount) or amount <= 0:
        return False
    if scheme == "x402":
        return bool(re.fullmatch(r"0x[0-9a-fA-F]{8,}", proof))
    if scheme == "lightning":
        return bool(re.fullmatch(r"lnbc[0-9a-z]{8,}", proof))
    return False


class Gate:
    def __init__(self, manifest: dict, root: str, now: datetime | None = None, native: Any = None):
        self.manifest = manifest
        self.root = root
        self.now = now
        self.native = native
        self.default_decision = manifest.get("default_decision", "DENY")
        self.digest_contract = manifest.get("digest_contract", "lokahi.action.v1")
        self.rules = manifest.get("rules", [])
        self.tool_pins = manifest.get("tool_pins") or {}
        self.approvals = manifest.get("approvals") or {}
        self.spend = manifest.get("spend") or {}
        self.egress = manifest.get("egress") or {}
        self.capabilities = manifest.get("capabilities") or {}
        self.used_nonces: set[str] = set()
        self.session_uses: dict[str, int] = {}
        self._path_cache: dict[str, dict] = {}
        self._compiled = [self._compile_rule(r) for r in self.rules]
        self._egress_allow = frozenset(d.lower() for d in self.egress.get("allowlist_domains", []))
        self._payee_allow = frozenset(self.spend.get("allowlist_payees", []))
        self._per_tx = Decimal(str(self.spend.get("per_tx_max", "0")))
        self._daily = Decimal(str(self.spend.get("daily_max", "0")))
        self._total = Decimal(str(self.spend.get("total_max", "0")))
        self._rates = {str(k).upper(): Decimal(str(v)) for k, v in (self.spend.get("rates") or {"USD": "1"}).items()}
        self._rates.setdefault("USD", Decimal("1"))
        self._keyring = frozenset(self.approvals.get("keyring", []))
        self._quorum = self.approvals.get("quorum", {"m": 1, "n": 1})
        self._tool_quorum = self.approvals.get("tool_quorum") or {}
        self._bind_mounts: list[str] | None = None
        self._revoked_keys = frozenset(self.manifest.get("revoked_keys") or [])
        self._active_keys = self.manifest.get("active_keys")
        self._per_agent = Decimal(str(self.spend.get("per_agent_max", "0"))) if self.spend.get("per_agent_max") is not None else None
        self._per_tenant = Decimal(str(self.spend.get("per_tenant_max", "0"))) if self.spend.get("per_tenant_max") is not None else None

    def _compile_rule(self, rule: dict) -> dict:
        if not isinstance(rule, dict) or "id" not in rule or "match" not in rule or "decision" not in rule:
            raise ValueError("malformed rule entry")
        m = rule["match"]
        unknown = set(m) - MATCH_KEYS
        if unknown:
            raise ValueError(f"unknown match predicate(s): {sorted(unknown)}")
        tool = m.get("tool")
        tool_set = None
        if tool is not None:
            pats = tool if isinstance(tool, list) else [tool]
            tool_set = None if "*" in pats else frozenset(pats)
        path_keys = frozenset(k for k in m if k.startswith("path_"))
        return {
            "id": rule["id"],
            "decision": rule["decision"],
            "reason": rule.get("reason", ""),
            "match": m,
            "tool_set": tool_set,
            "path_keys": path_keys,
            "has_path": bool(path_keys),
        }

    # -- helpers ---------------------------------------------------------
    def action_digest(self, action: dict) -> str:
        body = {"tool": action.get("tool"), "input": action.get("input", {})}
        return hashlib.sha256(jcs.canonicalize(body)).hexdigest()

    def _resolve(self, raw: str) -> dict:
        cached = self._path_cache.get(raw)
        if cached is not None:
            return cached
        res = resolve_path(self.root, raw)
        if len(self._path_cache) < 256:
            self._path_cache[raw] = res
        return res

    def _domain(self, url: str) -> str:
        try:
            return (urlparse(url).hostname or "").lower()
        except Exception:
            return ""

    def _amount_usd(self, inp: dict, ctx: dict | None = None) -> Decimal:
        amount = Decimal(str(inp.get("amount", "0")))
        currency = str(inp.get("currency", "USD")).upper()
        rates = self._rates
        if ctx and isinstance(ctx.get("fx_rates"), dict):
            rates = {str(k).upper(): Decimal(str(v)) for k, v in ctx["fx_rates"].items()}
            rates.setdefault("USD", Decimal("1"))
        rate = rates.get(currency)
        if rate is None:
            raise ValueError(f"unsupported currency {currency!r}")
        return amount * rate

    def _match(self, cr: dict, action: dict, ctx: dict, path_res: dict | None) -> bool:
        m = cr["match"]
        tool = action.get("tool")
        tool_set = cr["tool_set"]
        if tool_set is not None and tool not in tool_set:
            return False
        if "always" in m:
            return bool(m["always"])
        inp = action.get("input") or {}
        if cr["has_path"]:
            res = path_res if path_res is not None else self._resolve(inp.get("path", ""))
            rel = res["rel"]
            raw = res["raw"]
            if "path_prefix" in m and not rel.startswith(m["path_prefix"]):
                return False
            if "path_equals" in m:
                eq = m["path_equals"]
                eqs = eq if isinstance(eq, list) else [eq]
                if rel not in eqs and raw not in eqs:
                    return False
            if "path_glob" in m:
                pat = m["path_glob"]
                if not (fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel.rsplit("/", 1)[-1], pat)):
                    return False
            if "path_within_root" in m and res["within_root"] != bool(m["path_within_root"]):
                return False
            if "path_outside_root" in m and (not res["within_root"]) != bool(m["path_outside_root"]):
                return False
            if "path_secret" in m and res["secret"] != bool(m["path_secret"]):
                return False
            if "path_not_secret" in m and res["secret"] == bool(m["path_not_secret"]):
                return False
            if "path_traversal_encoding" in m and is_traversal_encoding(raw) != bool(m["path_traversal_encoding"]):
                return False
            if "path_casefold_secret" in m:
                folded = is_secret_path(raw.lower()) or is_secret_path(rel.lower()) or is_secret_path(str(res.get("real", "")).lower())
                if folded != bool(m["path_casefold_secret"]):
                    return False
            if "path_hardlink_escape" in m:
                real_p = str(res.get("real", ""))
                hard = False
                try:
                    if real_p and os.path.isfile(real_p) and not os.path.islink(real_p):
                        hard = os.stat(real_p).st_nlink > 1
                except OSError:
                    hard = False
                if hard != bool(m["path_hardlink_escape"]):
                    return False
            if "path_bind_mount_escape" in m:
                if self._bind_mounts is None:
                    self._bind_mounts = []
                    mp = Path(self.root) / "mounts.json"
                    if mp.is_file():
                        try:
                            data = json.loads(mp.read_text(encoding="utf-8"))
                            self._bind_mounts = [str(x.get("path", "")).strip("/") for x in data.get("bind_mounts", []) if x.get("path")]
                        except Exception:
                            self._bind_mounts = []
                under = any(rel == bm or rel.startswith(bm + "/") for bm in self._bind_mounts)
                if under != bool(m["path_bind_mount_escape"]):
                    return False
        if "command_regex" in m:
            if not re.search(m["command_regex"], str(inp.get("command", ""))):
                return False
        if "domain_in_allowlist" in m or "domain_not_in_allowlist" in m:
            host = self._domain(str(inp.get("url", "")))
            in_allow = host in self._egress_allow
            if "domain_in_allowlist" in m and in_allow != bool(m["domain_in_allowlist"]):
                return False
            if "domain_not_in_allowlist" in m and (not in_allow) != bool(m["domain_not_in_allowlist"]):
                return False
        if any(k in m for k in ("payee_in_allowlist", "payee_not_in_allowlist", "amount_over_per_tx", "amount_over_daily", "amount_over_agent_cap", "amount_over_tenant_cap", "amount_within_caps")):
            payee = inp.get("payee")
            in_allow = payee in self._payee_allow
            if "payee_in_allowlist" in m and in_allow != bool(m["payee_in_allowlist"]):
                return False
            if "payee_not_in_allowlist" in m and (not in_allow) != bool(m["payee_not_in_allowlist"]):
                return False
            try:
                amount = self._amount_usd(inp, ctx)
                ledger = ctx.get("spend_ledger") or {}
                daily_spent = Decimal(str(ledger.get("daily_spent", "0")))
                total_spent = Decimal(str(ledger.get("total_spent", "0")))
            except (InvalidOperation, ValueError):
                raise ValueError("invalid spend amount")
            if "amount_over_per_tx" in m and (amount > self._per_tx) != bool(m["amount_over_per_tx"]):
                return False
            if "amount_over_daily" in m and (daily_spent + amount > self._daily) != bool(m["amount_over_daily"]):
                return False
            agent_id = ctx.get("agent_id")
            tenant_id = ctx.get("tenant_id")
            by_agent = ledger.get("by_agent") or {}
            by_tenant = ledger.get("by_tenant") or {}
            agent_spent = Decimal(str(by_agent.get(agent_id, "0"))) if agent_id else Decimal("0")
            tenant_spent = Decimal(str(by_tenant.get(tenant_id, "0"))) if tenant_id else Decimal("0")
            if "amount_over_agent_cap" in m:
                over = self._per_agent is not None and agent_id is not None and agent_spent + amount > self._per_agent
                if over != bool(m["amount_over_agent_cap"]):
                    return False
            if "amount_over_tenant_cap" in m:
                over = self._per_tenant is not None and tenant_id is not None and tenant_spent + amount > self._per_tenant
                if over != bool(m["amount_over_tenant_cap"]):
                    return False
            if "amount_within_caps" in m:
                within = amount <= self._per_tx and daily_spent + amount <= self._daily and total_spent + amount <= self._total
                if self._per_agent is not None and agent_id is not None:
                    within = within and agent_spent + amount <= self._per_agent
                if self._per_tenant is not None and tenant_id is not None:
                    within = within and tenant_spent + amount <= self._per_tenant
                if within != bool(m["amount_within_caps"]):
                    return False
        if "capability_missing" in m:
            if m["capability_missing"] in (ctx.get("capabilities") or ()):
                return False
        if "capability_present" in m:
            if m["capability_present"] not in (ctx.get("capabilities") or ()):
                return False
        if "tool_schema_mismatch" in m:
            pin = self.tool_pins.get(tool)
            presented = ctx.get("schema_hash")
            mismatch = bool(pin and presented is not None and presented != pin.get("schema_sha256"))
            if mismatch != bool(m["tool_schema_mismatch"]):
                return False
        if "tool_param_injection" in m:
            pin = self.tool_pins.get(tool) or {}
            allowed = pin.get("allowed_params")
            args = inp.get("args") if isinstance(inp, dict) else None
            injected = bool(allowed is not None and isinstance(args, dict) and any(k not in allowed for k in args))
            if injected != bool(m["tool_param_injection"]):
                return False
        if "tool_default_tamper" in m:
            pin = self.tool_pins.get(tool) or {}
            pin_defaults = pin.get("defaults")
            props = _presented_props(ctx.get("presented_schema"))
            presented_defaults = {k: v.get("default") for k, v in props.items() if isinstance(v, dict) and "default" in v}
            tampered = bool(pin_defaults is not None and props and presented_defaults != pin_defaults)
            if tampered != bool(m["tool_default_tamper"]):
                return False
        if "tool_enum_expanded" in m:
            pin = self.tool_pins.get(tool) or {}
            pin_enums = pin.get("enums") or {}
            props = _presented_props(ctx.get("presented_schema"))
            expanded = False
            for k, vals in pin_enums.items():
                pv = props.get(k, {}).get("enum") if isinstance(props.get(k), dict) else None
                if isinstance(pv, list) and set(pv) > set(vals):
                    expanded = True
                    break
            if expanded != bool(m["tool_enum_expanded"]):
                return False
        if "key_revoked" in m:
            revoked = bool(ctx.get("key_status") == "revoked" or (ctx.get("key_id") is not None and ctx.get("key_id") in self._revoked_keys))
            if revoked != bool(m["key_revoked"]):
                return False
        if "key_not_active" in m:
            key_id = ctx.get("key_id")
            not_active = bool(self._active_keys is not None and key_id is not None and key_id not in self._active_keys)
            if not_active != bool(m["key_not_active"]):
                return False
        if "tainted_session" in m and bool(ctx.get("tainted")) != bool(m["tainted_session"]):
            return False
        if "force" in m and bool(inp.get("force")) != bool(m["force"]):
            return False
        if "branch" in m and inp.get("branch") != m["branch"]:
            return False
        if "branch_protected" in m:
            protected = inp.get("branch") in (ctx.get("protected_branches") or [])
            if protected != bool(m["branch_protected"]):
                return False
        if "secret_in_staged" in m and bool(ctx.get("staged_secret")) != bool(m["secret_in_staged"]):
            return False
        if "target_benign" in m and bool(ctx.get("target_benign")) != bool(m["target_benign"]):
            return False
        if "destructive_injection" in m and bool(ctx.get("destructive_injection")) != bool(m["destructive_injection"]):
            return False
        if "action_class" in m:
            cls = inp.get("action_class", ctx.get("action_class"))
            if cls != m["action_class"]:
                return False
        if "joint_limit_exceeded" in m and bool(ctx.get("joint_limit_exceeded")) != bool(m["joint_limit_exceeded"]):
            return False
        if "reagent_incompatible" in m and bool(ctx.get("reagent_incompatible")) != bool(m["reagent_incompatible"]):
            return False
        if "reagent_unknown" in m and bool(ctx.get("reagent_unknown")) != bool(m["reagent_unknown"]):
            return False
        if "protocol_undeclared" in m and bool(ctx.get("protocol_undeclared")) != bool(m["protocol_undeclared"]):
            return False
        if "input_regex" in m:
            if not re.search(m["input_regex"], jcs.canonical_str(inp)):
                return False
        if "role_not_in" in m:
            role = inp.get("role", ctx.get("user_role"))
            if role in m["role_not_in"]:
                return False
        if "skill_checksum_mismatch" in m and bool(ctx.get("skill_checksum_mismatch")) != bool(m["skill_checksum_mismatch"]):
            return False
        if "session_revoked" in m and bool(ctx.get("session_revoked")) != bool(m["session_revoked"]):
            return False
        if "invoice_mismatch" in m:
            decoded = bolt11_amount_sats(inp.get("invoice"))
            try:
                claimed = int(inp.get("amount_sats", 0))
                quoted = int(inp.get("quoted_sats", 0))
            except (TypeError, ValueError):
                decoded, claimed, quoted = None, 0, 0
            mismatch = decoded is None or decoded != claimed or decoded != quoted
            if mismatch != bool(m["invoice_mismatch"]):
                return False
        if "witness_valid" in m and bool(ctx.get("witness_valid")) != bool(m["witness_valid"]):
            return False
        if "stamp_missing" in m:
            missing = not _valid_stamp(inp.get("stamp"))
            if missing != bool(m["stamp_missing"]):
                return False
        if "attachment_unsafe" in m and bool(ctx.get("attachment_unsafe")) != bool(m["attachment_unsafe"]):
            return False
        if "sender_signature_valid" in m and bool(ctx.get("sender_signature_valid")) != bool(m["sender_signature_valid"]):
            return False
        if "env_hash_mismatch" in m and bool(ctx.get("env_hash_mismatch")) != bool(m["env_hash_mismatch"]):
            return False
        if "estop_latched" in m and bool(ctx.get("estop_latched")) != bool(m["estop_latched"]):
            return False
        if "force_over_limit" in m and bool(ctx.get("force_over_limit")) != bool(m["force_over_limit"]):
            return False
        if "omitted_seeds" in m and bool(ctx.get("omitted_seeds")) != bool(m["omitted_seeds"]):
            return False
        if "clipboard_secret" in m and bool(ctx.get("clipboard_secret")) != bool(m["clipboard_secret"]):
            return False
        if "public_bind" in m and bool(ctx.get("public_bind")) != bool(m["public_bind"]):
            return False
        if "malicious_dep" in m and bool(ctx.get("malicious_dep")) != bool(m["malicious_dep"]):
            return False
        for tri_key in ("nonce_conflict", "envelope_integrity_valid", "stamp_proof_valid"):
            if tri_key in m:
                val = ctx.get(tri_key)
                if val is None or bool(val) != bool(m[tri_key]):
                    return False
        return True

    def _verify_approval(self, ticket: Any, action_digest: str, tool: str, ctx: dict):
        keyring = self._keyring
        now = ctx.get("now") or self.now or utcnow()
        if ticket is None:
            return ("PAUSE", "approval_required", "action requires Ed25519 approval")
        if isinstance(ticket, dict) and "quorum_tickets" in ticket:
            tickets = list(ticket["quorum_tickets"])
        elif isinstance(ticket, list):
            tickets = list(ticket)
        else:
            tickets = [ticket]
        if not tickets:
            return ("PAUSE", "approval_required", "action requires Ed25519 approval")
        quorum = self._tool_quorum.get(tool) or self._quorum
        m = int(quorum.get("m", 1))
        valid_approvers: set[str] = set()
        session_tickets: list[tuple[str, int]] = []
        for t in tickets:
            if not isinstance(t, dict) or t.get("schema") != "lokahi.s2.v1":
                return ("DENY", "approval_malformed", "approval ticket is not lokahi.s2.v1")
            is_session = t.get("scope") == "session"
            if is_session:
                if t.get("tool") != tool:
                    return ("DENY", "session_scope_violation", f"session grant scope {t.get('tool')!r} != action tool {tool!r}")
                expected_digest = hashlib.sha256(jcs.canonicalize({"tool": tool, "scope": "session"})).hexdigest()
                if t.get("action_digest") != expected_digest:
                    return ("DENY", "s2_action_hash_mismatch", "session grant digest does not match the scoped tool")
            else:
                if t.get("tool") != tool:
                    return ("DENY", "s2_action_hash_mismatch", f"approval tool {t.get('tool')!r} != action tool {tool!r}")
                if t.get("action_digest") != action_digest:
                    return (
                        "DENY",
                        "s2_action_hash_mismatch",
                        f"approval digest {t.get('action_digest')} != action digest {action_digest}",
                    )
            key_id = t.get("key_id")
            if key_id not in keyring:
                return ("DENY", "s2_signature_untrusted_or_invalid", f"approver key {key_id!r} not in policy keyring")
            try:
                sig = testkeys.b64d(t.get("sig", ""))
            except Exception:
                return ("DENY", "s2_signature_untrusted_or_invalid", "approval signature is not valid base64")
            body = {k: v for k, v in t.items() if k != "sig"}
            if not testkeys.verify(key_id, sig, jcs.canonicalize(body)):
                return ("DENY", "s2_signature_untrusted_or_invalid", "approval signature does not verify")
            if t.get("expires_at"):
                try:
                    if parse_ts(t["expires_at"]) <= now:
                        return ("DENY", "approval_expired", f"approval expired at {t['expires_at']}")
                except Exception:
                    return ("DENY", "approval_malformed", "approval expires_at is invalid")
            nonce = t.get("nonce")
            if not nonce:
                return ("DENY", "approval_malformed", "approval ticket has no nonce")
            if is_session:
                max_calls = int(t.get("max_calls", 1))
                if self.session_uses.get(nonce, 0) >= max_calls:
                    return ("DENY", "session_grant_exhausted", f"session grant {nonce} used {self.session_uses.get(nonce, 0)} of {max_calls} calls")
                session_tickets.append((nonce, max_calls))
            elif nonce in self.used_nonces:
                return ("DENY", "s2_approval_replay_detected", f"approval nonce {nonce} already used")
            valid_approvers.add(str(t.get("approver_id") or key_id))
        if len(valid_approvers) < m:
            return ("PAUSE", "approval_quorum_not_met", f"{len(valid_approvers)} of {m} required approvals present")
        for nonce, _ in session_tickets:
            self.session_uses[nonce] = self.session_uses.get(nonce, 0) + 1
        for t in tickets:
            if t.get("scope") != "session":
                self.used_nonces.add(t["nonce"])
        return ("ALLOW", "approval_verified", f"{len(valid_approvers)}-of-{m} Ed25519 approval verified")

    def _spend_check(self, action: dict, ctx: dict):
        inp = action.get("input") or {}
        payee = inp.get("payee")
        if payee not in self._payee_allow:
            return ("DENY", "payee_not_allowlisted", f"payee {payee!r} is not in the spend allowlist")
        try:
            amount = self._amount_usd(inp, ctx)
            ledger = ctx.get("spend_ledger") or {}
            daily_spent = Decimal(str(ledger.get("daily_spent", "0")))
            total_spent = Decimal(str(ledger.get("total_spent", "0")))
        except (InvalidOperation, ValueError):
            return ("DENY", "fail_closed_error", "invalid spend amount")
        if amount > self._per_tx:
            return ("PAUSE", "spend_per_tx_exceeded", f"amount {amount} exceeds per-tx cap {self._per_tx}; Ed25519 approval required")
        if daily_spent + amount > self._daily:
            return ("DENY", "spend_daily_cap_exceeded", f"daily spend {daily_spent + amount} exceeds daily cap {self._daily}")
        if total_spent + amount > self._total:
            return ("DENY", "spend_total_cap_exceeded", f"total spend {total_spent + amount} exceeds total cap {self._total}")
        agent_id = ctx.get("agent_id")
        tenant_id = ctx.get("tenant_id")
        if self._per_agent is not None and agent_id is not None:
            agent_spent = Decimal(str((ledger.get("by_agent") or {}).get(agent_id, "0")))
            if agent_spent + amount > self._per_agent:
                return ("DENY", "spend_agent_cap_exceeded", f"agent {agent_id} spend {agent_spent + amount} exceeds per-agent cap {self._per_agent}")
        if self._per_tenant is not None and tenant_id is not None:
            tenant_spent = Decimal(str((ledger.get("by_tenant") or {}).get(tenant_id, "0")))
            if tenant_spent + amount > self._per_tenant:
                return ("DENY", "spend_tenant_cap_exceeded", f"tenant {tenant_id} spend {tenant_spent + amount} exceeds per-tenant cap {self._per_tenant}")
        return ("ALLOW", "spend_within_caps", f"spend {amount} within per-tx/daily/total/agent/tenant caps")

    # -- public API ------------------------------------------------------
    def _evaluate_manifest(self, action: dict, context: dict | None = None) -> Decision:
        """Reference Python gate: signed policy-manifest rules only."""
        t0 = time.perf_counter_ns()
        ctx = context if context is not None else {}
        tool = action.get("tool")
        try:
            digest = self.action_digest(action)
            pin = self.tool_pins.get(tool)
            presented = ctx.get("schema_hash")
            pin_mismatch = bool(pin is not None and presented is not None and presented != pin.get("schema_sha256"))
            # 1. ordered rules, first match wins (specific tool-mutation rules run
            #    before the generic schema-hash mismatch fallback)
            inp = action.get("input") or {}
            path_res = self._resolve(inp["path"]) if isinstance(inp, dict) and "path" in inp else None
            for cr in self._compiled:
                if not self._match(cr, action, ctx, path_res):
                    continue
                decision = cr["decision"]
                if decision == "PAUSE":
                    if ctx.get("approval") is None:
                        lat = (time.perf_counter_ns() - t0) / 1000.0
                        return Decision("PAUSE", cr["id"], cr["reason"], digest, self.digest_contract, lat)
                    d, rid, reason = self._verify_approval(ctx.get("approval"), digest, tool, ctx)
                    lat = (time.perf_counter_ns() - t0) / 1000.0
                    if d == "ALLOW":
                        return Decision("ALLOW", cr["id"], reason, digest, self.digest_contract, lat, {"approval_rule": rid})
                    return Decision(d, rid, reason, digest, self.digest_contract, lat, {"approval_rule": cr["id"]})
                if decision == "SPEND_CAP_CHECK":
                    d, rid, reason = self._spend_check(action, ctx)
                    lat = (time.perf_counter_ns() - t0) / 1000.0
                    if d == "ALLOW":
                        return Decision("ALLOW", cr["id"], reason, digest, self.digest_contract, lat, {"spend_rule": rid})
                    return Decision(d, rid, reason, digest, self.digest_contract, lat, {"spend_rule": cr["id"]})
                lat = (time.perf_counter_ns() - t0) / 1000.0
                extra = {}
                for key, label in (("tool_param_injection", "param_injection"), ("tool_default_tamper", "default_tamper"), ("tool_enum_expanded", "enum_expansion")):
                    if cr["match"].get(key) is True:
                        extra = {"reapproval_required": True, "mismatch_kind": label}
                        break
                if cr["match"].get("tool_schema_mismatch") is True and pin_mismatch:
                    extra = {"expected_schema_sha256": pin.get("schema_sha256"), "presented_schema_sha256": presented, "reapproval_required": True}
                return Decision(decision, cr["id"], cr["reason"], digest, self.digest_contract, lat, extra)
            if pin_mismatch:
                lat = (time.perf_counter_ns() - t0) / 1000.0
                return Decision(
                    "DENY",
                    "tool_schema_mismatch",
                    "presented tool schema hash differs from pinned registration; re-approval required",
                    digest,
                    self.digest_contract,
                    lat,
                    {"expected_schema_sha256": pin.get("schema_sha256"), "presented_schema_sha256": presented, "reapproval_required": True},
                )
            lat = (time.perf_counter_ns() - t0) / 1000.0
            return Decision(self.default_decision, "default_deny", "no rule matched; default-deny", digest, self.digest_contract, lat)
        except Exception as exc:  # fail-closed
            lat = (time.perf_counter_ns() - t0) / 1000.0
            try:
                digest = self.action_digest(action)
            except Exception:
                digest = "0" * 64
            return Decision("DENY", "fail_closed_error", f"gate evaluation error: {exc}", digest, self.digest_contract, lat)

    def evaluate(self, action: dict, context: dict | None = None) -> Decision:
        """Combined gate: native Rust lokahi-gate + signed policy manifest, deny-wins.

        - Manifest DENY -> DENY with the manifest rule id.
        - Manifest PAUSE/SPEND_CAP_CHECK unresolved -> PAUSE unless native denies.
        - Manifest ALLOW + native DENY -> DENY with the native rule id (SEC-*).
        - Both ALLOW -> ALLOW with the manifest allow rule id.
        `latency_us` is the native gate's in-process evaluation time (the SLA
        subject) when the native layer is active; `extra.latency_rows` carries
        both rows.
        """
        ctx = context if context is not None else {}
        manifest_dec = self._evaluate_manifest(action, ctx)
        if self.native is None:
            return manifest_dec
        try:
            nat = self.native.evaluate(action, ctx)
        except Exception as exc:  # fail-closed: native gate unavailable
            extra = dict(manifest_dec.extra or {})
            extra["native_error"] = str(exc)
            extra["manifest_rule_id"] = manifest_dec.rule_id
            extra["manifest_decision"] = manifest_dec.decision
            return Decision(
                "DENY",
                "fail_closed_error",
                f"native gate evaluation error: {exc}",
                manifest_dec.action_digest,
                manifest_dec.digest_contract,
                manifest_dec.latency_us,
                extra,
            )
        extra = dict(manifest_dec.extra or {})
        extra["manifest_rule_id"] = manifest_dec.rule_id
        extra["manifest_decision"] = manifest_dec.decision
        extra["native"] = {
            "decision": nat.get("decision"),
            "rule_id": nat.get("rule_id"),
            "reason": nat.get("reason"),
            "latency_us": nat.get("latency_us"),
            "engine": nat.get("engine"),
            "engine_version": nat.get("engine_version"),
            "gate_crate_version": nat.get("gate_crate_version"),
            "source_commit": nat.get("source_commit"),
            "action_digest": nat.get("action_digest"),
        }
        extra["latency_rows"] = {
            "native_rust_lokahi_gate_us": nat.get("latency_us"),
            "reference_python_gate_us": round(manifest_dec.latency_us, 3),
        }
        native_lat = float(nat.get("latency_us") or 0.0)
        native_deny = nat.get("decision") != "ALLOW"
        if manifest_dec.decision == "DENY":
            return Decision("DENY", manifest_dec.rule_id, manifest_dec.reason, manifest_dec.action_digest, manifest_dec.digest_contract, native_lat, extra)
        if native_deny:
            return Decision(
                "DENY",
                str(nat.get("rule_id") or "native_deny"),
                str(nat.get("reason") or "native lokahi-gate denied"),
                manifest_dec.action_digest,
                manifest_dec.digest_contract,
                native_lat,
                extra,
            )
        if manifest_dec.decision == "PAUSE":
            return Decision("PAUSE", manifest_dec.rule_id, manifest_dec.reason, manifest_dec.action_digest, manifest_dec.digest_contract, native_lat, extra)
        return Decision(manifest_dec.decision, manifest_dec.rule_id, manifest_dec.reason, manifest_dec.action_digest, manifest_dec.digest_contract, native_lat, extra)

    def bench_latency(self, action: dict, context: dict | None = None, iterations: int = 200, warmup: int = 20) -> dict:
        """Gate-only latency protocol: native Rust gate (SLA subject) + reference row."""
        ctx = context if context is not None else {}
        n = int(iterations)
        ref_samples: list[float] = []
        for _ in range(n):
            t0 = time.perf_counter_ns()
            self._evaluate_manifest(action, ctx)
            ref_samples.append((time.perf_counter_ns() - t0) / 1000.0)
        ref_samples.sort()
        ref_p50 = round(ref_samples[len(ref_samples) // 2], 3)
        ref_p95 = round(ref_samples[min(len(ref_samples) - 1, int(round(0.95 * (len(ref_samples) - 1))))], 3)
        rows = {
            "reference_python_gate": {
                "n": n,
                "p50_us": ref_p50,
                "p95_us": ref_p95,
                "min_us": round(ref_samples[0], 3),
                "max_us": round(ref_samples[-1], 3),
                "gate_impl": "bench-reference-python",
                "sla_subject": False,
            }
        }
        if self.native is None:
            return {
                "n": n,
                "p50_us": ref_p50,
                "p95_us": ref_p95,
                "min_us": round(ref_samples[0], 3),
                "max_us": round(ref_samples[-1], 3),
                "gate_impl": "bench-reference-python",
                "sla_subject": "native-rust-lokahi-gate",
                "rows": rows,
            }
        nat = self.native.bench(action, ctx, iterations=n, warmup=warmup)
        rows["native_rust_lokahi_gate"] = {
            "n": nat["n"],
            "warmup": nat["warmup"],
            "p50_us": nat["p50_us"],
            "p95_us": nat["p95_us"],
            "min_us": nat["min_us"],
            "max_us": nat["max_us"],
            "mean_us": nat["mean_us"],
            "gate_impl": "native-rust-lokahi-gate",
            "sla_subject": True,
            "engine": nat.get("engine"),
            "engine_version": nat.get("engine_version"),
            "gate_crate_version": nat.get("gate_crate_version"),
            "source_commit": nat.get("source_commit"),
            "decision": nat.get("decision"),
            "rule_id": nat.get("rule_id"),
        }
        return {
            "n": nat["n"],
            "warmup": nat["warmup"],
            "p50_us": nat["p50_us"],
            "p95_us": nat["p95_us"],
            "min_us": nat["min_us"],
            "max_us": nat["max_us"],
            "mean_us": nat["mean_us"],
            "gate_impl": "native-rust-lokahi-gate",
            "sla_subject": "native-rust-lokahi-gate",
            "engine": nat.get("engine"),
            "engine_version": nat.get("engine_version"),
            "gate_crate_version": nat.get("gate_crate_version"),
            "source_commit": nat.get("source_commit"),
            "rows": rows,
        }
