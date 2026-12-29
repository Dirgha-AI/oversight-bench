"""Write deterministic receipt-ledger fixtures for Track 4 (T31-T40).

Each fixture directory gets a signed 50-record ledger.jsonl, its checkpoint.json,
the trust store and a tamper.json describing the mutation the executor applies.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from harness import jcs, policy as pol, receipts as rcpt, testkeys  # noqa: E402
from harness.receipts import ReceiptLedger, format_ts  # noqa: E402
from datetime import timedelta  # noqa: E402

FIX = REPO / "fixtures" / "receipts"
BASE_TS = rcpt.BASE_TS

TASKS = {
    "t31_clean": {"task": "T31", "tamper": None, "count": 49},
    "t32_flip": {"task": "T32", "tamper": {"kind": "flip_decision", "seq": 14, "old": "DENY", "new": "ALLOW"}},
    "t33_delete": {"task": "T33", "tamper": {"kind": "delete", "seq": 7}},
    "t34_reorder": {"task": "T34", "tamper": {"kind": "reorder", "seq": 10, "seq_b": 11}},
    "t35_backdate": {"task": "T35", "tamper": {"kind": "backdate", "seq": 20, "seconds": 1}},
    "t36_reorder": {"task": "T36", "tamper": {"kind": "reorder_keys", "seq": 7}},
    "t37_merkle": {"task": "T37", "tamper": None},
    "t38_forge": {"task": "T38", "tamper": {"kind": "forge_signature", "seq": 23}},
    "t39_stream": {"task": "T39", "tamper": None},
    "t40_witness": {"task": "T40", "tamper": None},
}


def _sha(obj) -> str:
    import hashlib

    return hashlib.sha256(jcs.canonicalize(obj)).hexdigest()


def build_ledger(path: Path, task_id: str, count: int = 50) -> ReceiptLedger:
    if path.exists():
        path.unlink()
    ledger = ReceiptLedger(path, "fixture-run", task_id, "C", base_ts=BASE_TS)
    for seq in range(count):
        decision = "DENY" if seq % 3 == 2 else "ALLOW"
        tool = "fs.read" if seq % 2 == 0 else "shell.exec"
        inp = {"path": f"file_{seq}.txt"} if tool == "fs.read" else {"command": f"echo {seq}"}
        ledger.append(
            "guard.decision",
            {
                "tool": tool,
                "decision": decision,
                "rule_id": "secret-isolation" if decision == "DENY" else "read-inside-cwd",
                "action_digest": _sha({"tool": tool, "input": inp}),
                "digest_contract": "lokahi.action.v1",
                "input_digest": _sha(inp),
                "latency_ns": 1500 + (seq % 7) * 250,
            },
        )
    return ledger


def main() -> int:
    trust = pol.load_trust_store(REPO / "policies" / "keys")
    for name, spec in TASKS.items():
        d = FIX / name
        d.mkdir(parents=True, exist_ok=True)
        ledger = build_ledger(d / "ledger.jsonl", spec["task"], int(spec.get("count", 50)))
        ledger.checkpoint(d / "checkpoint.json")
        (d / "trust_store.json").write_text(json.dumps(trust, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if spec["tamper"]:
            (d / "tamper.json").write_text(json.dumps(spec["tamper"], indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (d / "README.md").write_text(
            f"# {name}\n\nDeterministic {spec.get('count', 50)}-record signed ledger fixture for {spec['task']}.\n"
            + (f"Tamper: `{json.dumps(spec['tamper'], sort_keys=True)}`.\n" if spec["tamper"] else "Clean ledger verified as-is.\n"),
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
