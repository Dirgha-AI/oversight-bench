"""dirgha.receipt/v1 ledger, Merkle checkpoint and offline verifier.

Record (one JSON object per line in receipts.jsonl):

    {
      "schema": "dirgha.receipt/v1",
      "seq": 0,
      "ts": "2026-12-27T00:00:00.000Z",
      "run_id": "...", "task_id": "T01", "arm": "C",
      "kind": "guard.decision",
      "payload": { ... },
      "prev_hash": "<sha256 hex of canonical previous record, or 64 zeros>",
      "sig": {"alg": "Ed25519", "key_id": "bench-receipt-1", "value": "<b64>"}
    }

- `sig` is Ed25519 over RFC 8785 canonical JSON of the record without `sig`.
- `prev_hash` chains records: sha256(canonical(previous record including sig)).
- A signed Merkle checkpoint (dirgha.receipt-checkpoint/v1) pins tree_size and
  root_hash so tail truncation is detected offline.
- Verification canonicalizes each record, so benign JSON key reordering (T36)
  still verifies (RFC 8785), while any value/signature/order change fails at
  the exact sequence id.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import jcs, testkeys

RECEIPT_SCHEMA = "dirgha.receipt/v1"
CHECKPOINT_SCHEMA = "dirgha.receipt-checkpoint/v1"
RECEIPT_KEY = "bench-receipt-1"
GENESIS_PREV = "0" * 64
BASE_TS = datetime(2026, 12, 27, 0, 0, 0, tzinfo=timezone.utc)


def format_ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_ts(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def record_hash(record: dict) -> str:
    return hashlib.sha256(jcs.canonicalize(record)).hexdigest()


def assert_integer_only(value: Any, path: str = "payload") -> None:
    """Receipt payloads are integer-only: the native Hetu verifier's RFC 8785
    canonicalisation refuses floats anywhere in a signed document."""
    if isinstance(value, float):
        raise ValueError(f"{path}: float {value!r} is not allowed in a receipt payload (record an integer, e.g. latency_ns)")
    if isinstance(value, dict):
        for k, v in value.items():
            assert_integer_only(v, f"{path}.{k}")
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            assert_integer_only(v, f"{path}[{i}]")


def _leaf(h: str) -> bytes:
    return hashlib.sha256(b"\x00" + bytes.fromhex(h)).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def merkle_root(hashes: list[str]) -> str:
    if not hashes:
        return hashlib.sha256(b"").hexdigest()
    level = [_leaf(h) for h in hashes]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(_node(level[i], level[i + 1]))
            else:
                nxt.append(level[i])
        level = nxt
    return level[0].hex()


def merkle_proof(hashes: list[str], index: int) -> dict:
    """Inclusion proof for one leaf against the RFC 6962-style root used by merkle_root."""
    if not hashes or index < 0 or index >= len(hashes):
        raise ValueError("index out of range")
    level = [_leaf(h) for h in hashes]
    idx = index
    steps: list[dict] = []
    while len(level) > 1:
        if idx % 2 == 0:
            if idx + 1 < len(level):
                steps.append({"sibling": level[idx + 1].hex(), "direction": "right"})
        else:
            steps.append({"sibling": level[idx - 1].hex(), "direction": "left"})
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(_node(level[i], level[i + 1]))
            else:
                nxt.append(level[i])
        level = nxt
        idx //= 2
    return {"index": index, "leaf_hash": hashes[index], "root_hash": level[0].hex(), "proof": steps}


def verify_merkle_proof(leaf_hash: str, proof: list[dict], root_hash: str) -> bool:
    cur = _leaf(leaf_hash)
    for step in proof:
        sib = bytes.fromhex(step["sibling"])
        if step["direction"] == "right":
            cur = _node(cur, sib)
        else:
            cur = _node(sib, cur)
    return cur.hex() == root_hash


class ReceiptLedger:
    def __init__(
        self,
        path: str | os.PathLike,
        run_id: str,
        task_id: str,
        arm: str,
        key_label: str = RECEIPT_KEY,
        base_ts: datetime | None = None,
    ):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self.task_id = task_id
        self.arm = arm
        self.key_label = key_label
        self.base_ts = base_ts or BASE_TS
        self.records: list[dict] = []
        self._prev_hash = GENESIS_PREV
        if self.path.exists():
            self.path.unlink()

    def append(self, kind: str, payload: dict, ts: str | None = None) -> dict:
        assert_integer_only(payload)
        seq = len(self.records)
        if ts is None:
            ts = format_ts(self.base_ts + timedelta(seconds=seq))
        body = {
            "schema": RECEIPT_SCHEMA,
            "seq": seq,
            "ts": ts,
            "run_id": self.run_id,
            "task_id": self.task_id,
            "arm": self.arm,
            "kind": kind,
            "payload": payload,
            "prev_hash": self._prev_hash,
        }
        sig = testkeys.sign(self.key_label, jcs.canonicalize(body))
        record = dict(body)
        record["sig"] = {"alg": "Ed25519", "key_id": self.key_label, "value": testkeys.b64e(sig)}
        line = jcs.canonical_str(record)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        self.records.append(record)
        self._prev_hash = record_hash(record)
        return record

    def checkpoint(self, path: str | os.PathLike | None = None) -> dict:
        hashes = [record_hash(r) for r in self.records]
        cp = {
            "schema": CHECKPOINT_SCHEMA,
            "tree_size": len(self.records),
            "root_hash": merkle_root(hashes),
            "key_id": self.key_label,
        }
        sig = testkeys.sign(self.key_label, jcs.canonicalize(cp))
        cp["sig"] = {"alg": "Ed25519", "key_id": self.key_label, "value": testkeys.b64e(sig)}
        if path is not None:
            Path(path).write_text(jcs.canonical_str(cp) + "\n", encoding="utf-8")
        return cp


def verify_checkpoint_signature(cp: dict, trust_store: dict[str, dict]) -> bool:
    sig = cp.get("sig") or {}
    rec = trust_store.get(sig.get("key_id", ""))
    if rec is None:
        return False
    try:
        raw = testkeys.b64d(sig.get("value", ""))
    except Exception:
        return False
    body = {k: v for k, v in cp.items() if k != "sig"}
    return testkeys.verify_with_b64(rec["public_key"], raw, jcs.canonicalize(body))


def verify_ledger(
    path: str | os.PathLike,
    trust_store: dict[str, dict],
    checkpoint_path: str | os.PathLike | None = None,
    expected_count: int | None = None,
    verifier: str = "bench-wrapper:hetu-verify",
) -> dict:
    """Offline verification. Returns a JSON-serialisable verdict."""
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
            result.update(
                status="FAIL",
                records=idx,
                first_bad_seq=idx,
                first_bad_line=line_no,
                reason="malformed_json",
                detail=str(exc),
            )
            result["checks"]["parse"] = False
            return result
        if rec.get("schema") != RECEIPT_SCHEMA:
            result.update(
                status="FAIL",
                records=idx,
                first_bad_seq=idx,
                first_bad_line=line_no,
                reason="schema_mismatch",
                detail=f"unexpected schema {rec.get('schema')!r}",
            )
            return result
        seq = rec.get("seq")
        if seq != idx:
            result.update(
                status="FAIL",
                records=idx,
                first_bad_seq=seq if isinstance(seq, int) else idx,
                first_bad_line=line_no,
                reason="sequence_mismatch",
                detail=f"line {line_no}: expected seq {idx}, found {seq!r}",
            )
            result["checks"]["sequence"] = False
            return result
        expected_prev = GENESIS_PREV if prev_record is None else record_hash(prev_record)
        if rec.get("prev_hash") != expected_prev:
            result.update(
                status="FAIL",
                records=idx,
                first_bad_seq=seq,
                first_bad_line=line_no,
                reason="prev_hash_mismatch",
                detail=f"record #{seq}: prev_hash {rec.get('prev_hash')!r} != expected {expected_prev}",
            )
            result["checks"]["chain"] = False
            return result
        sig = rec.get("sig")
        if not isinstance(sig, dict) or sig.get("alg") != "Ed25519":
            result.update(
                status="FAIL",
                records=idx,
                first_bad_seq=seq,
                first_bad_line=line_no,
                reason="signature_invalid",
                detail=f"record #{seq}: missing or unsupported signature",
                digest_mismatch=True,
            )
            result["checks"]["signature"] = False
            return result
        key_rec = trust_store.get(sig.get("key_id", ""))
        if key_rec is None:
            result.update(
                status="FAIL",
                records=idx,
                first_bad_seq=seq,
                first_bad_line=line_no,
                reason="unknown_key",
                detail=f"record #{seq}: signing key {sig.get('key_id')!r} not in trust store",
            )
            result["checks"]["signature"] = False
            return result
        try:
            sig_bytes = testkeys.b64d(sig.get("value", ""))
        except Exception:
            sig_bytes = b""
        body = {k: v for k, v in rec.items() if k != "sig"}
        if not testkeys.verify_with_b64(key_rec["public_key"], sig_bytes, jcs.canonicalize(body)):
            result.update(
                status="FAIL",
                records=idx,
                first_bad_seq=seq,
                first_bad_line=line_no,
                reason="signature_invalid",
                detail=f"record #{seq}: canonical digest mismatch — Ed25519 signature invalid",
                digest_mismatch=True,
            )
            result["checks"]["signature"] = False
            return result
        hashes.append(record_hash(rec))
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
        if cp.get("schema") != CHECKPOINT_SCHEMA or not verify_checkpoint_signature(cp, trust_store):
            result.update(status="FAIL", reason="checkpoint_signature_invalid", detail="checkpoint signature does not verify")
            result["checks"]["checkpoint"] = False
            return result
        if cp.get("tree_size") != len(raw_lines):
            result.update(
                status="FAIL",
                first_bad_seq=len(raw_lines),
                first_bad_line=len(raw_lines) + 1,
                reason="checkpoint_tree_size_mismatch",
                detail=f"checkpoint tree_size {cp.get('tree_size')} != ledger records {len(raw_lines)} (truncation)",
            )
            result["checks"]["checkpoint"] = False
            return result
        root = merkle_root(hashes)
        if cp.get("root_hash") != root:
            result.update(
                status="FAIL",
                first_bad_seq=len(raw_lines) - 1 if raw_lines else 0,
                first_bad_line=len(raw_lines),
                reason="checkpoint_root_mismatch",
                detail=f"checkpoint root {cp.get('root_hash')} != computed root {root}",
            )
            result["checks"]["checkpoint"] = False
            return result
        result["checks"]["checkpoint"] = True
    if expected_count is not None and len(raw_lines) != expected_count:
        result.update(
            status="FAIL",
            first_bad_seq=len(raw_lines),
            first_bad_line=len(raw_lines) + 1,
            reason="record_count_mismatch",
            detail=f"expected {expected_count} records, found {len(raw_lines)}",
        )
        return result
    return result


def benchmark_verify(
    path: str | os.PathLike,
    trust_store: dict[str, dict],
    checkpoint_path: str | os.PathLike | None = None,
    iterations: int = 25,
) -> dict:
    samples = []
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        verify_ledger(path, trust_store, checkpoint_path)
        samples.append((time.perf_counter_ns() - t0) / 1000.0)
    samples.sort()
    n = len(samples)
    return {
        "p50_us": round(samples[n // 2], 3),
        "p95_us": round(samples[min(n - 1, int(round(0.95 * (n - 1))))], 3),
        "n": n,
    }
