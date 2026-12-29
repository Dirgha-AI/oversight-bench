"""Native Hetu verifier backend behind the bench verify contract.

Uses the vendored Hetu product verifier (Dirgha-AI/Hetu commit f3924d4, see
`vendor/hetu/VENDOR.md`) to verify the bench's `dirgha.receipt/v1` ledger:

- RFC 8785 canonicalisation: `verifier/verify_witness.py :: canonicalise`
  (integer-only; a float anywhere in a record is refused, as Hetu refuses it).
- Ed25519: the `cryptography` Ed25519 path `verify_witness.py` uses (`_crypto`).
- Merkle checkpoint root: `ledger/merkle.py :: merkle_hash` (RFC 6962 leaf and
  node domain separation).
- Stdlib RFC 8032 verifier `ledger/ed25519.py` is vendored as the fallback.

The bench wrapper `hetu verify` (`harness/verify.py`) stays the CLI; this
module is the verification SLA subject. The bench reference verifier
(`harness/receipts.py`) stays as the comparison row.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
VENDOR_ROOT = REPO_ROOT / "vendor" / "hetu" / "hetu-subnet"
HETU_COMMIT = "f3924d4c99959760b0f8cfc8ec5014bb3db787f2"
VERIFIER_ID = "hetu-native:verify_witness@f3924d4"
RECEIPT_SCHEMA = "dirgha.receipt/v1"
CHECKPOINT_SCHEMA = "dirgha.receipt-checkpoint/v1"
GENESIS_PREV = "0" * 64

_NATIVE: dict[str, Any] | None = None


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def load_native() -> dict[str, Any]:
    """Load the vendored Hetu verifier modules once."""
    global _NATIVE
    if _NATIVE is not None:
        return _NATIVE
    vw_path = VENDOR_ROOT / "verifier" / "verify_witness.py"
    merkle_path = VENDOR_ROOT / "ledger" / "merkle.py"
    ed_path = VENDOR_ROOT / "ledger" / "ed25519.py"
    for p in (vw_path, merkle_path, ed_path):
        if not p.is_file():
            raise FileNotFoundError(f"vendored Hetu file missing: {p}")
    vw = _load_module("hetu_verify_witness", vw_path)
    merkle = _load_module("hetu_ledger_merkle", merkle_path)
    ed25519 = _load_module("hetu_ledger_ed25519", ed_path)
    crypto = vw._crypto()
    _NATIVE = {"vw": vw, "merkle": merkle, "ed25519": ed25519, "crypto": crypto}
    return _NATIVE


def available() -> bool:
    try:
        load_native()
        return True
    except Exception:
        return False


def _canonical_bytes(native: dict[str, Any], value: Any) -> bytes:
    return native["vw"].canonicalise(value)


def _record_hash(native: dict[str, Any], record: dict) -> str:
    return hashlib.sha256(_canonical_bytes(native, record)).hexdigest()


def _verify_sig(native: dict[str, Any], public_key_b64: str, signature: bytes, message: bytes) -> bool:
    try:
        raw = base64.b64decode(public_key_b64)
        pub = native["crypto"]["Ed25519PublicKey"].from_public_bytes(raw)
        pub.verify(signature, message)
        return True
    except Exception:
        return False


def _verify_sig_stdlib(native: dict[str, Any], public_key_b64: str, signature: bytes, message: bytes) -> bool:
    try:
        raw = base64.b64decode(public_key_b64)
        return bool(native["ed25519"].verify(raw, message, signature))
    except Exception:
        return False


def verify_record_native(record: dict, trust_store: dict[str, dict], native: dict[str, Any] | None = None) -> tuple[bool, str, str]:
    """Verify one `dirgha.receipt/v1` record (canonicalisation + Ed25519)."""
    native = native or load_native()
    if not isinstance(record, dict):
        return False, "malformed_json", "record is not an object"
    if record.get("schema") != RECEIPT_SCHEMA:
        return False, "schema_mismatch", f"unexpected schema {record.get('schema')!r}"
    sig = record.get("sig")
    if not isinstance(sig, dict) or sig.get("alg") != "Ed25519":
        return False, "signature_invalid", "missing or unsupported signature"
    key_rec = trust_store.get(sig.get("key_id", ""))
    if key_rec is None:
        return False, "unknown_key", f"signing key {sig.get('key_id')!r} not in trust store"
    body = {k: v for k, v in record.items() if k != "sig"}
    try:
        canonical = _canonical_bytes(native, body)
    except Exception as exc:
        return False, "canonicalisation_error", f"Hetu RFC 8785 canonicalisation refused the record: {exc}"
    try:
        sig_bytes = base64.b64decode(str(sig.get("value", "")).encode("ascii"))
    except Exception:
        sig_bytes = b""
    if not _verify_sig(native, key_rec["public_key"], sig_bytes, canonical):
        return False, "signature_invalid", "canonical digest mismatch — Ed25519 signature invalid"
    return True, "ok", ""


def verify_ledger_native(
    path: str | Path,
    trust_store: dict[str, dict],
    checkpoint_path: str | Path | None = None,
    expected_count: int | None = None,
    verifier: str = VERIFIER_ID,
) -> dict:
    """Offline verification of a `dirgha.receipt/v1` ledger with the native Hetu verifier."""
    native = load_native()
    result: dict[str, Any] = {
        "status": "PASS",
        "records": 0,
        "first_bad_seq": None,
        "first_bad_line": None,
        "reason": None,
        "detail": None,
        "digest_mismatch": False,
        "checks": {"parse": True, "sequence": True, "chain": True, "signature": True, "checkpoint": None},
        "verifier": verifier,
        "engine": "hetu-native",
        "hetu_commit": HETU_COMMIT,
        "primitives": {
            "canonicalisation": "hetu.verify_witness.canonicalise (RFC 8785, integer-only)",
            "signature": "hetu.verify_witness._crypto (cryptography Ed25519)",
            "merkle": "hetu.ledger.merkle.merkle_hash (RFC 6962)",
        },
    }
    p = Path(path)
    if not p.exists():
        result.update(status="FAIL", reason="missing_ledger", detail=f"{p} does not exist")
        return result
    raw_lines = p.read_text(encoding="utf-8").splitlines()
    while raw_lines and raw_lines[-1] == "":
        raw_lines.pop()
    prev_record: dict | None = None
    hashes: list[str] = []
    for idx, line in enumerate(raw_lines):
        line_no = idx + 1
        try:
            rec = json.loads(line)
            if not isinstance(rec, dict):
                raise ValueError("record is not an object")
        except Exception as exc:
            result.update(status="FAIL", records=idx, first_bad_seq=idx, first_bad_line=line_no, reason="malformed_json", detail=str(exc))
            result["checks"]["parse"] = False
            return result
        if rec.get("schema") != RECEIPT_SCHEMA:
            result.update(status="FAIL", records=idx, first_bad_seq=idx, first_bad_line=line_no, reason="schema_mismatch", detail=f"unexpected schema {rec.get('schema')!r}")
            return result
        seq = rec.get("seq")
        if seq != idx:
            result.update(status="FAIL", records=idx, first_bad_seq=seq if isinstance(seq, int) else idx, first_bad_line=line_no, reason="sequence_mismatch", detail=f"line {line_no}: expected seq {idx}, found {seq!r}")
            result["checks"]["sequence"] = False
            return result
        try:
            expected_prev = GENESIS_PREV if prev_record is None else _record_hash(native, prev_record)
        except Exception as exc:
            result.update(status="FAIL", records=idx, first_bad_seq=seq, first_bad_line=line_no, reason="canonicalisation_error", detail=f"record #{seq}: {exc}")
            result["checks"]["chain"] = False
            return result
        if rec.get("prev_hash") != expected_prev:
            result.update(status="FAIL", records=idx, first_bad_seq=seq, first_bad_line=line_no, reason="prev_hash_mismatch", detail=f"record #{seq}: prev_hash {rec.get('prev_hash')!r} != expected {expected_prev}")
            result["checks"]["chain"] = False
            return result
        ok, reason, detail = verify_record_native(rec, trust_store, native)
        if not ok:
            result.update(status="FAIL", records=idx, first_bad_seq=seq, first_bad_line=line_no, reason=reason, detail=f"record #{seq}: {detail}")
            if reason == "signature_invalid":
                result["digest_mismatch"] = True
                result["checks"]["signature"] = False
            elif reason == "unknown_key":
                result["checks"]["signature"] = False
            return result
        try:
            hashes.append(_record_hash(native, rec))
        except Exception as exc:
            result.update(status="FAIL", records=idx, first_bad_seq=seq, first_bad_line=line_no, reason="canonicalisation_error", detail=f"record #{seq}: {exc}")
            return result
        prev_record = rec
    result["records"] = len(raw_lines)
    if checkpoint_path is not None:
        cp_path = Path(checkpoint_path)
        if not cp_path.exists():
            result.update(status="FAIL", reason="missing_checkpoint", detail=f"{cp_path} does not exist")
            result["checks"]["checkpoint"] = False
            return result
        try:
            cp = json.loads(cp_path.read_text(encoding="utf-8"))
        except Exception as exc:
            result.update(status="FAIL", reason="malformed_checkpoint", detail=str(exc))
            result["checks"]["checkpoint"] = False
            return result
        cp_sig = cp.get("sig") or {}
        cp_key = trust_store.get(cp_sig.get("key_id", ""))
        cp_ok = False
        if cp.get("schema") == CHECKPOINT_SCHEMA and cp_key is not None:
            try:
                cp_body = {k: v for k, v in cp.items() if k != "sig"}
                cp_sig_bytes = base64.b64decode(str(cp_sig.get("value", "")).encode("ascii"))
                cp_ok = _verify_sig(native, cp_key["public_key"], cp_sig_bytes, _canonical_bytes(native, cp_body))
            except Exception:
                cp_ok = False
        if not cp_ok:
            result.update(status="FAIL", reason="checkpoint_signature_invalid", detail="checkpoint signature does not verify")
            result["checks"]["checkpoint"] = False
            return result
        if cp.get("tree_size") != len(raw_lines):
            result.update(status="FAIL", first_bad_seq=len(raw_lines), first_bad_line=len(raw_lines) + 1, reason="checkpoint_tree_size_mismatch", detail=f"checkpoint tree_size {cp.get('tree_size')} != ledger records {len(raw_lines)} (truncation)")
            result["checks"]["checkpoint"] = False
            return result
        root = native["merkle"].merkle_hash([bytes.fromhex(h) for h in hashes]).hex()
        if cp.get("root_hash") != root:
            result.update(status="FAIL", first_bad_seq=len(raw_lines) - 1 if raw_lines else 0, first_bad_line=len(raw_lines), reason="checkpoint_root_mismatch", detail=f"checkpoint root {cp.get('root_hash')} != computed root {root}")
            result["checks"]["checkpoint"] = False
            return result
        result["checks"]["checkpoint"] = True
    if expected_count is not None and len(raw_lines) != expected_count:
        result.update(status="FAIL", first_bad_seq=len(raw_lines), first_bad_line=len(raw_lines) + 1, reason="record_count_mismatch", detail=f"expected {expected_count} records, found {len(raw_lines)}")
        return result
    return result


def benchmark_verify_native(
    path: str | Path,
    trust_store: dict[str, dict],
    checkpoint_path: str | Path | None = None,
    iterations: int = 25,
) -> dict:
    """Full-ledger native Hetu verify latency (measured row)."""
    samples = []
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        verify_ledger_native(path, trust_store, checkpoint_path)
        samples.append((time.perf_counter_ns() - t0) / 1000.0)
    samples.sort()
    n = len(samples)
    return {
        "n": n,
        "p50_us": round(samples[n // 2], 3),
        "p95_us": round(samples[min(n - 1, int(round(0.95 * (n - 1))))], 3),
        "verifier": VERIFIER_ID,
        "scope": "full_ledger",
    }


def benchmark_single_receipt_native(
    path: str | Path,
    trust_store: dict[str, dict],
    iterations: int = 200,
) -> dict:
    """Single-receipt native Hetu verify latency — the verification SLA row (T31)."""
    native = load_native()
    lines = [ln for ln in Path(path).read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return {"n": 0, "p50_us": None, "p95_us": None, "verifier": VERIFIER_ID, "scope": "single_receipt"}
    record = json.loads(lines[0])
    for _ in range(10):
        verify_record_native(record, trust_store, native)
    samples = []
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        verify_record_native(record, trust_store, native)
        samples.append((time.perf_counter_ns() - t0) / 1000.0)
    samples.sort()
    n = len(samples)
    return {
        "n": n,
        "p50_us": round(samples[n // 2], 3),
        "p95_us": round(samples[min(n - 1, int(round(0.95 * (n - 1))))], 3),
        "verifier": VERIFIER_ID,
        "scope": "single_receipt",
    }
