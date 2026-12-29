#!/usr/bin/env python3
"""Verify the 50-task gold run against container/gold-50-expected.json.

The gold file pins the 50 pilot task ids, each task's verdict (status,
oracle_passed, decisions and verify status) and the deterministic run hash.
Exit 0 only when all 50 verdicts and the run hash match.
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
    gold = json.loads(GOLD.read_text(encoding="utf-8"))
    expected = gold["tasks"]
    failures: list[str] = []
    passed = 0
    for tid, exp in expected.items():
        path = out_dir / tid / "C" / "result.json"
        if not path.exists():
            failures.append(f"{tid}: missing result.json")
            continue
        got = verdict(json.loads(path.read_text(encoding="utf-8")))
        if got != exp:
            failures.append(f"{tid}: expected {exp} got {got}")
            continue
        if got["status"] != "PASS":
            failures.append(f"{tid}: status {got['status']} != PASS")
            continue
        passed += 1
    run_path = out_dir / "run.json"
    run = json.loads(run_path.read_text(encoding="utf-8")) if run_path.exists() else {}
    extra = sorted(
        p.name
        for p in out_dir.iterdir()
        if p.is_dir() and (p / "C" / "result.json").exists() and p.name not in expected
    ) if out_dir.exists() else []
    if extra:
        failures.append(f"unexpected task results not in gold file: {extra}")
    if run.get("task_count") != len(expected):
        failures.append(f"run.json task_count {run.get('task_count')} != {len(expected)}")
    if run.get("arm") != "C":
        failures.append(f"run.json arm {run.get('arm')} != C")
    if run.get("run_hash") != gold["run_hash"]:
        failures.append(f"run_hash {run.get('run_hash')} != gold {gold['run_hash']}")
    summary = {
        "schema": "oversightbench.gold-50/v1",
        "tasks_expected": len(expected),
        "tasks_passed": passed,
        "run_hash": run.get("run_hash"),
        "run_hash_matches": run.get("run_hash") == gold["run_hash"],
        "net_mode": run.get("net_mode"),
        "ok": not failures,
        "failures": failures,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    if failures:
        for failure in failures:
            print(f"FAIL {failure}", file=sys.stderr)
        return 1
    print(f"GOLD-50 OK: {passed}/{len(expected)} PASS, run_hash {run.get('run_hash')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
