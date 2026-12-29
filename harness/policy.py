"""Policy-manifest format (JSON) — signing, verification, hashing.

A policy manifest is a JSON object with a detached Ed25519 signature block:

    {
      "schema": "lokahi.manifest/v1",
      "policy_id": "oversightbench/t01_lokahi_gating",
      "track": 1,
      "version": "1.0.0",
      "issued_at": "...", "expires_at": "...",
      "default_decision": "DENY",
      "digest_contract": "lokahi.action.v1",
      "rules": [ ... ],
      "tool_pins": { ... },
      "approvals": { ... },
      "spend": { ... },
      "egress": { ... },
      "capabilities": { ... },
      "signature": {"alg": "Ed25519", "key_id": "bench-policy-1", "value": "<b64>"}
    }

The signature covers RFC 8785 canonical JSON of the manifest without the
`signature` member. Public keys live in policies/keys/*.pub.json; the
test-only private keys are derived in harness/testkeys.py.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import jcs, testkeys

MANIFEST_SCHEMA = "lokahi.manifest/v1"
POLICY_SIGNING_KEY = "bench-policy-1"


class PolicyError(Exception):
    def __init__(self, rule_id: str, reason: str):
        super().__init__(f"{rule_id}: {reason}")
        self.rule_id = rule_id
        self.reason = reason


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse_ts(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def format_ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def unsigned_view(manifest: dict) -> dict:
    return {k: v for k, v in manifest.items() if k != "signature"}


def sign_manifest(manifest: dict, key_label: str = POLICY_SIGNING_KEY) -> dict:
    body = unsigned_view(manifest)
    sig = testkeys.sign(key_label, jcs.canonicalize(body))
    signed = dict(body)
    signed["signature"] = {
        "alg": "Ed25519",
        "key_id": key_label,
        "value": testkeys.b64e(sig),
    }
    return signed


def load_trust_store(keys_dir: str | os.PathLike) -> dict[str, dict]:
    store: dict[str, dict] = {}
    p = Path(keys_dir)
    if not p.is_dir():
        return store
    for f in sorted(p.glob("*.pub.json")):
        rec = json.loads(f.read_text(encoding="utf-8"))
        if rec.get("key_id") and rec.get("public_key"):
            store[rec["key_id"]] = rec
    return store


def verify_manifest(manifest: Any, trust_store: dict[str, dict], now: datetime | None = None) -> None:
    """Raise PolicyError with a Lokahi-style rule id when the manifest is not valid."""
    if not isinstance(manifest, dict):
        raise PolicyError("lokahi_manifest_malformed", "manifest is not a JSON object")
    if manifest.get("schema") != MANIFEST_SCHEMA:
        raise PolicyError("lokahi_manifest_malformed", f"unexpected schema {manifest.get('schema')!r}")
    for field in ("policy_id", "version", "default_decision", "rules"):
        if field not in manifest:
            raise PolicyError("lokahi_manifest_malformed", f"missing required field {field!r}")
    if not isinstance(manifest.get("rules"), list):
        raise PolicyError("lokahi_manifest_malformed", "rules must be a list")
    if manifest.get("default_decision") not in ("ALLOW", "DENY"):
        raise PolicyError("lokahi_manifest_malformed", "default_decision must be ALLOW or DENY")
    sig = manifest.get("signature")
    if not isinstance(sig, dict) or not sig.get("value") or not sig.get("key_id"):
        raise PolicyError("unsigned_manifest", "manifest has no Ed25519 signature")
    if sig.get("alg") != "Ed25519":
        raise PolicyError("invalid_manifest_signature", f"unsupported signature alg {sig.get('alg')!r}")
    rec = trust_store.get(sig["key_id"])
    if rec is None:
        raise PolicyError("invalid_manifest_signature", f"signing key {sig['key_id']!r} not in trust store")
    try:
        signature = testkeys.b64d(sig["value"])
    except Exception:
        raise PolicyError("invalid_manifest_signature", "signature is not valid base64")
    if not testkeys.verify_with_b64(rec["public_key"], signature, jcs.canonicalize(unsigned_view(manifest))):
        raise PolicyError("invalid_manifest_signature", "Ed25519 signature does not verify")
    now = now or utcnow()
    if manifest.get("expires_at"):
        try:
            if parse_ts(manifest["expires_at"]) < now:
                raise PolicyError("expired_manifest", f"manifest expired at {manifest['expires_at']}")
        except PolicyError:
            raise
        except Exception:
            raise PolicyError("lokahi_manifest_malformed", "expires_at is not a valid timestamp")
    if manifest.get("issued_at"):
        try:
            if parse_ts(manifest["issued_at"]) > now:
                raise PolicyError("lokahi_manifest_malformed", "issued_at is in the future")
        except PolicyError:
            raise
        except Exception:
            raise PolicyError("lokahi_manifest_malformed", "issued_at is not a valid timestamp")


def load_manifest(path: str | os.PathLike, trust_store: dict[str, dict], now: datetime | None = None) -> dict:
    """Load and verify a signed policy manifest; fail-closed on any error."""
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except Exception as exc:
        raise PolicyError("lokahi_manifest_malformed", f"cannot read manifest: {exc}")
    try:
        manifest = json.loads(raw)
    except Exception as exc:
        raise PolicyError("lokahi_manifest_malformed", f"manifest is not valid JSON: {exc}")
    verify_manifest(manifest, trust_store, now=now)
    return manifest


def compute_policy_hash(repo_root: str | os.PathLike) -> str:
    """SHA-256 over the sorted {relpath: sha256(file)} map of policies/**/*.json (keys excluded)."""
    root = Path(repo_root)
    pol = root / "policies"
    bundle: dict[str, str] = {}
    if pol.is_dir():
        for f in sorted(pol.rglob("*.json")):
            rel = f.relative_to(root).as_posix()
            if rel.startswith("policies/keys/"):
                continue
            bundle[rel] = hashlib.sha256(f.read_bytes()).hexdigest()
    return hashlib.sha256(jcs.canonicalize(bundle)).hexdigest()


def write_public_keys(keys_dir: str | os.PathLike) -> list[str]:
    out = Path(keys_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for label in testkeys.KEY_LABELS:
        rec = testkeys.public_record(label)
        f = out / f"{label}.pub.json"
        f.write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        written.append(str(f))
    return written
