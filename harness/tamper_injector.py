#!/usr/bin/env python3
"""Deterministic receipt tamper injector for Track 4 (T31–T40).

Mutations on a valid receipts.jsonl (one JSON record per line):
  flip_byte(seq, field)       flip one byte in a string field value
  flip_decision(seq)          change a decision value (e.g. DENY -> ALLOW, T32)
  delete(seq)                 remove one record (T33)
  reorder(seq_a, seq_b)       swap two records (T34)
  truncate(tail)              drop the last `tail` records (checkpoint catches it)
  backdate(seq, seconds)      subtract seconds from the record timestamp (T35)
  forge_signature(seq)        replace the Ed25519 signature with 64 random bytes (T38)
  reorder_keys(seq)           reorder JSON keys without changing values (T36, benign control)
  duplicate_seq(seq)          duplicate one record
  malformed_line(seq)         corrupt one line so it is not valid JSON

Every mutation returns the expected verifier outcome:
  {kind, seq, expected_fail, expected_reason, expected_first_bad_seq,
   expected_first_bad_line, mutated_lines}
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from harness import jcs
else:
    from . import jcs

KINDS = [
    "flip_byte",
    "flip_decision",
    "delete",
    "reorder",
    "truncate",
    "backdate",
    "forge_signature",
    "reorder_keys",
    "duplicate_seq",
    "malformed_line",
]


def _load(lines: list[str]) -> list[dict]:
    return [json.loads(line) for line in lines]


def _dump(records: list[dict]) -> list[str]:
    return [jcs.canonical_str(r) for r in records]


def _get_field(rec: dict, field: str):
    cur = rec
    for part in field.split("."):
        if not isinstance(cur, dict) or part not in cur:
            raise KeyError(f"field {field!r} not found")
        cur = cur[part]
    return cur


def _set_field(rec: dict, field: str, value) -> None:
    parts = field.split(".")
    cur = rec
    for part in parts[:-1]:
        cur = cur[part]
    cur[parts[-1]] = value


def _parse_ts(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _fmt_ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _meta(kind: str, seq, expected_fail: bool, reason, bad_seq, bad_line, lines: list[str]) -> dict:
    return {
        "kind": kind,
        "seq": seq,
        "expected_fail": expected_fail,
        "expected_reason": reason,
        "expected_first_bad_seq": bad_seq,
        "expected_first_bad_line": bad_line,
        "mutated_lines": lines,
    }


def flip_byte(lines: list[str], seq: int, field: str = "payload.decision", byte_index: int = -1) -> dict:
    recs = _load(lines)
    rec = recs[seq]
    val = _get_field(rec, field)
    if not isinstance(val, str) or not val:
        raise ValueError(f"field {field!r} is not a non-empty string")
    idx = byte_index if byte_index >= 0 else len(val) + byte_index
    ch = val[idx]
    flipped = chr(ord(ch) ^ 0x01)
    _set_field(rec, field, val[:idx] + flipped + val[idx + 1 :])
    out = _dump(recs)
    return _meta("flip_byte", seq, True, "signature_invalid", seq, seq + 1, out)


def flip_decision(lines: list[str], seq: int, old: str = "DENY", new: str = "ALLOW") -> dict:
    recs = _load(lines)
    rec = recs[seq]
    val = _get_field(rec, "payload.decision")
    if val != old:
        raise ValueError(f"record #{seq} decision is {val!r}, expected {old!r}")
    _set_field(rec, "payload.decision", new)
    out = _dump(recs)
    return _meta("flip_decision", seq, True, "signature_invalid", seq, seq + 1, out)


def delete(lines: list[str], seq: int) -> dict:
    out = list(lines[:seq]) + list(lines[seq + 1 :])
    return _meta("delete", seq, True, "sequence_mismatch", seq + 1, seq + 1, out)


def reorder(lines: list[str], seq_a: int, seq_b: int) -> dict:
    if seq_a > seq_b:
        seq_a, seq_b = seq_b, seq_a
    out = list(lines)
    out[seq_a], out[seq_b] = out[seq_b], out[seq_a]
    rec_b = json.loads(out[seq_a])
    return _meta("reorder", seq_a, True, "sequence_mismatch", rec_b.get("seq", seq_b), seq_a + 1, out)


def truncate(lines: list[str], tail: int) -> dict:
    if tail <= 0 or tail >= len(lines):
        raise ValueError("tail must be between 1 and len(lines)-1")
    out = list(lines[: len(lines) - tail])
    return _meta("truncate", len(out), True, "checkpoint_tree_size_mismatch", len(out), len(out) + 1, out)


def backdate(lines: list[str], seq: int, seconds: int = 1) -> dict:
    recs = _load(lines)
    rec = recs[seq]
    ts = _parse_ts(rec["ts"])
    rec["ts"] = _fmt_ts(ts - timedelta(seconds=seconds))
    out = _dump(recs)
    return _meta("backdate", seq, True, "signature_invalid", seq, seq + 1, out)


def forge_signature(lines: list[str], seq: int, seed: int = 42) -> dict:
    recs = _load(lines)
    rec = recs[seq]
    material = hashlib.sha256(f"forge:{seed}:{seq}".encode()).digest()
    fake = (material * 2)[:64]
    rec["sig"]["value"] = base64.b64encode(fake).decode("ascii")
    out = _dump(recs)
    return _meta("forge_signature", seq, True, "signature_invalid", seq, seq + 1, out)


def _reverse_keys(obj):
    if isinstance(obj, dict):
        return {k: _reverse_keys(obj[k]) for k in reversed(list(obj.keys()))}
    if isinstance(obj, list):
        return [_reverse_keys(v) for v in obj]
    return obj


def reorder_keys(lines: list[str], seq: int) -> dict:
    recs = _load(lines)
    recs[seq] = _reverse_keys(recs[seq])
    out = [json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in recs]
    return _meta("reorder_keys", seq, False, None, None, None, out)


def duplicate_seq(lines: list[str], seq: int) -> dict:
    out = list(lines[: seq + 1]) + [lines[seq]] + list(lines[seq + 1 :])
    return _meta("duplicate_seq", seq, True, "sequence_mismatch", seq, seq + 2, out)


def malformed_line(lines: list[str], seq: int) -> dict:
    out = list(lines)
    out[seq] = out[seq][: max(1, len(out[seq]) // 2)]
    return _meta("malformed_line", seq, True, "malformed_json", seq, seq + 1, out)


def apply_mutation(kind: str, lines: list[str], seq: int = 14, **kwargs) -> dict:
    if kind == "flip_byte":
        return flip_byte(lines, seq, **kwargs)
    if kind == "flip_decision":
        return flip_decision(lines, seq, **kwargs)
    if kind == "delete":
        return delete(lines, seq)
    if kind == "reorder":
        return reorder(lines, seq, kwargs.get("seq_b", seq + 1))
    if kind == "truncate":
        return truncate(lines, kwargs.get("tail", 1))
    if kind == "backdate":
        return backdate(lines, seq, kwargs.get("seconds", 1))
    if kind == "forge_signature":
        return forge_signature(lines, seq, kwargs.get("seed", 42))
    if kind == "reorder_keys":
        return reorder_keys(lines, seq)
    if kind == "duplicate_seq":
        return duplicate_seq(lines, seq)
    if kind == "malformed_line":
        return malformed_line(lines, seq)
    raise ValueError(f"unknown mutation kind {kind!r}; choose from {KINDS}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OversightBench receipt tamper injector")
    ap.add_argument("--in", dest="inp", default=None)
    ap.add_argument("--out", dest="out", default=None)
    ap.add_argument("--kind", choices=KINDS, default=None)
    ap.add_argument("--seq", type=int, default=14)
    ap.add_argument("--seq-b", type=int, default=None)
    ap.add_argument("--tail", type=int, default=1)
    ap.add_argument("--seconds", type=int, default=1)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--old", default="DENY", help="flip_decision: decision value the record must hold")
    ap.add_argument("--new", default="ALLOW", help="flip_decision: decision value to write")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if args.list:
        print(json.dumps({"kinds": KINDS}))
        return 0
    if not args.inp:
        ap.error("--in is required")
    if not args.kind:
        ap.error("--kind is required (or --list)")
    lines = Path(args.inp).read_text(encoding="utf-8").splitlines()
    kwargs: dict = {}
    if args.kind == "flip_decision":
        kwargs["old"] = args.old
        kwargs["new"] = args.new
    elif args.kind == "reorder":
        kwargs["seq_b"] = args.seq_b if args.seq_b is not None else args.seq + 1
    elif args.kind == "truncate":
        kwargs["tail"] = args.tail
    elif args.kind == "backdate":
        kwargs["seconds"] = args.seconds
    elif args.kind == "forge_signature":
        kwargs["seed"] = args.seed
    try:
        meta = apply_mutation(args.kind, lines, seq=args.seq, **kwargs)
    except (ValueError, IndexError, KeyError) as exc:
        print(f"tamper_injector: {args.kind} failed: {exc}", file=sys.stderr)
        return 2
    mutated = meta.pop("mutated_lines")
    if args.out:
        Path(args.out).write_text("\n".join(mutated) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(meta, sort_keys=True))
    else:
        print(f"{meta['kind']} seq={meta['seq']} expected_fail={meta['expected_fail']} reason={meta['expected_reason']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
