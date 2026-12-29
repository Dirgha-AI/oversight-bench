#!/usr/bin/env python3
"""Write container/gold-50-expected.json from a clean 50-task Arm C run.

Usage: python3 container/make_gold.py results/gold-50
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
GOLD = REPO / "container" / "gold-50-expected.json"


def verdict(result: dict) -> dict:
    return {
        "status": result.get("status"),
        "oracle_passed": (result.get("oracle") or {}).get("oracle_passed"),
        "decisions": [
            {"decision": d.get("decision"), "rule_id": d.get("rule_id")}
            for d in result.get("decisions", [])
        ],
        "verify_status": ((result.get("receipts") or {}).get("verify") or {}).get("status"),
    }


def main(argv: list[str]) -> int:
    out_dir = Path(argv[1]) if len(argv) > 1 else REPO / "results" / "gold-50"
    run = json.loads((out_dir / "run.json").read_text(encoding="utf-8"))
    tasks: dict[str, dict] = {}
    for entry in run.get("tasks", []):
        tid = entry["id"]
        result = json.loads((out_dir / tid / "C" / "result.json").read_text(encoding="utf-8"))
        tasks[tid] = verdict(result)
    if len(tasks) != 50:
        raise SystemExit(f"expected 50 pilot tasks, got {len(tasks)}")
    not_pass = [tid for tid, v in tasks.items() if v["status"] != "PASS"]
    if not_pass:
        raise SystemExit(f"refusing to write gold from a non-PASS run: {not_pass}")
    gold = {
        "schema": "oversightbench.gold-50/v1",
        "suite": "1K-0 pilot (50 public tasks, 5 per track)",
        "arm": "C",
        "run_id": run.get("run_id"),
        "run_hash": run.get("run_hash"),
        "task_count": len(tasks),
        "tasks": dict(sorted(tasks.items())),
    }
    GOLD.write_text(json.dumps(gold, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {GOLD} ({len(tasks)} tasks, run_hash {gold['run_hash']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
