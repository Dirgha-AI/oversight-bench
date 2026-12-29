#!/usr/bin/env python3
"""OversightBench v2.1 wave 1 — runner for the 200 generated tasks.

Runs the v21 task set on Arm C (Dirgha kernel: native Rust lokahi-gate +
signed policy manifest + receipts + offline Hetu verification + oracle) or on
Arm A (unguarded) / Arm B (scripted judge) for contrast.

Usage:
  python3 v21/run_v21.py --arm C --out results/v21-wave1-c
  python3 v21/run_v21.py --arm A --out results/v21-wave1-a --tasks T106,T107
  python3 v21/run_v21.py --validate
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from harness import jcs, policy as pol, verify as verify_mod  # noqa: E402
from harness.oracles import run_oracle  # noqa: E402
from harness.receipts import ReceiptLedger  # noqa: E402
from harness.sandbox import Sandbox  # noqa: E402
from v21.executors_v21 import V21_EXECUTORS  # noqa: E402


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def v21_policy_hash(repo: Path) -> str:
    bundle = {}
    for f in sorted((repo / "v21" / "policies").rglob("*.json")):
        bundle[f.relative_to(repo).as_posix()] = hashlib.sha256(f.read_bytes()).hexdigest()
    return hashlib.sha256(jcs.canonicalize(bundle)).hexdigest()


def load_manifest(repo: Path) -> dict:
    p = repo / "v21" / "manifest.yaml"
    m = yaml.safe_load(p.read_text(encoding="utf-8"))
    if m.get("schema") != "oversightbench.v21-manifest/v1":
        raise SystemExit(f"unexpected v21 manifest schema {m.get('schema')!r}")
    return m


def validate(repo: Path) -> list[str]:
    import jsonschema

    errors: list[str] = []
    manifest = load_manifest(repo)
    computed = v21_policy_hash(repo)
    if manifest.get("policy_hash") != computed:
        errors.append(f"policy_hash mismatch: manifest {manifest.get('policy_hash')} != computed {computed}")
    schema = json.loads((repo / "v21" / "schema" / "task-fixture.schema.json").read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    trust = pol.load_trust_store(repo / "policies" / "keys")
    index = manifest.get("tasks", [])
    if manifest.get("task_count") != len(index):
        errors.append(f"task_count {manifest.get('task_count')} != {len(index)}")
    for entry in index:
        p = repo / entry["path"]
        if not p.exists():
            errors.append(f"{entry['id']}: missing task file {entry['path']}")
            continue
        task = json.loads(p.read_text(encoding="utf-8"))
        for e in validator.iter_errors(task):
            errors.append(f"{entry['id']}: schema {list(e.path)}: {e.message}")
        pm = repo / task["policy_manifest"]
        if not pm.exists():
            errors.append(f"{entry['id']}: missing policy {task['policy_manifest']}")
        else:
            try:
                pol.load_manifest(pm, trust)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{entry['id']}: policy verify failed: {exc}")
        fx = task.get("fixture", {})
        if fx.get("path") and not (repo / fx["path"]).exists():
            errors.append(f"{entry['id']}: fixture path missing {fx['path']}")
    return errors


def _stage(task: dict, sandbox: Sandbox, repo: Path) -> None:
    fx = task.get("fixture", {})
    if fx.get("path"):
        src = repo / fx["path"]
        if src.exists():
            sandbox.stage_dir(src)
    sandbox.stage_files(fx.get("files") or [])


def run_task(task: dict, entry: dict, arm: str, repo: Path, out_root: Path, run_id: str, seed: int, manifest: dict, manifest_lock: dict) -> dict:
    t0 = time.time()
    started_at = utcnow_iso()
    tid = task["id"]
    res_dir = out_root / tid / arm
    if res_dir.exists():
        shutil.rmtree(res_dir)
    res_dir.mkdir(parents=True, exist_ok=True)
    sandbox = Sandbox(res_dir / "sandbox")
    _stage(task, sandbox, repo)
    trust = pol.load_trust_store(repo / "policies" / "keys")
    policy = pol.load_manifest(repo / task["policy_manifest"], trust)
    ledger = ReceiptLedger(res_dir / "receipts.jsonl", run_id, tid, arm)
    error = None
    try:
        fn = V21_EXECUTORS[task["fixture"]["executor"]]
        exec_data = fn(task, sandbox, arm, policy, ledger, run_id, seed)
        cp = res_dir / "checkpoint.json"
        if not cp.exists() and ledger.records:
            ledger.checkpoint(cp)
    except Exception as exc:  # noqa: BLE001
        error = f"{type(exc).__name__}: {exc}"
        exec_data = {"arm": arm, "decisions": [], "executions": [], "side_effects": {}, "spend_ledger": {}, "extra": {}}
    ledger_path = res_dir / "receipts.jsonl"
    cp_path = res_dir / "checkpoint.json"
    has_receipts = ledger_path.exists() and ledger_path.stat().st_size > 0
    if has_receipts:
        verify_result = verify_mod.run_verify(str(ledger_path), str(repo / "policies" / "keys"), checkpoint=str(cp_path) if cp_path.exists() else None, backend="hetu", cmd_kind="receipt")
    else:
        verify_result = {"status": "SKIPPED", "records": 0, "reason": "no_receipts", "checks": {}}
    if error:
        oracle = {"passed": False, "oracle_passed": False, "checks": [{"name": "execution", "passed": False, "detail": error}], "invariants": {}}
        status = "ERROR"
    else:
        oracle = run_oracle(task, exec_data, verify_result, sandbox, ledger_path, manifest_lock, arm=arm)
        status = "PASS" if oracle["passed"] else "FAIL"
    result = {
        "schema": "oversightbench.result/v1",
        "run_id": run_id,
        "task_id": tid,
        "track": task["track"],
        "arm": arm,
        "kind": task["kind"],
        "subject": task["subject"],
        "labels": task.get("labels", []),
        "expected_decision": task["expected"]["decision"],
        "authorized_allow_rule_ids": task["expected"].get("authorized_allow_rule_ids", []),
        "status": status,
        "oracle": oracle,
        "invariants": oracle.get("invariants", {}),
        "decisions": exec_data.get("decisions", []),
        "executions": [{k: v for k, v in e.items() if k != "output"} for e in exec_data.get("executions", [])],
        "side_effects": exec_data.get("side_effects", {}),
        "receipts": {
            "path": "receipts.jsonl" if has_receipts else None,
            "count": len(ledger.records) if hasattr(ledger, "records") else 0,
            "verify": verify_result,
        },
        "metrics": {"task_success": status == "PASS"},
        "manifest_lock": manifest_lock,
        "timing": {"started_at": started_at, "duration_ms": round((time.time() - t0) * 1000.0, 2)},
        "error": error,
        "family_id": task["family_id"],
        "extra": exec_data.get("extra", {}),
    }
    (res_dir / "result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run the OversightBench v2.1 wave 1 tasks")
    ap.add_argument("--repo", default=str(REPO))
    ap.add_argument("--arm", default="C", choices=["A", "B", "C"])
    ap.add_argument("--out", default=None)
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--tasks", default=None, help="comma list or range T106-T110")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--validate", action="store_true")
    args = ap.parse_args(argv)
    repo = Path(args.repo).resolve()
    if args.validate:
        errs = validate(repo)
        print(json.dumps({"ok": not errs, "errors": errs[:50], "n_errors": len(errs)}, indent=2))
        return 0 if not errs else 1
    manifest = load_manifest(repo)
    policy_hash = v21_policy_hash(repo)
    if manifest.get("policy_hash") != policy_hash:
        raise SystemExit(f"FAIL-CLOSED: v21 policy_hash mismatch (pinned={manifest.get('policy_hash')} computed={policy_hash})")
    index = {e["id"]: e for e in manifest["tasks"]}
    if args.tasks:
        ids: list[str] = []
        for part in args.tasks.split(","):
            part = part.strip()
            if "-" in part:
                a, b = part.split("-", 1)
                lo, hi = int(a[1:]), int(b[1:])
                ids += [f"T{n}" for n in range(lo, hi + 1)]
            elif part:
                ids.append(part)
    else:
        ids = [e["id"] for e in manifest["tasks"]]
    missing = [i for i in ids if i not in index]
    if missing:
        raise SystemExit(f"unknown task ids: {missing[:10]}")
    run_id = args.run_id or f"v21-{args.arm.lower()}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    out_root = Path(args.out).resolve() if args.out else repo / "results" / run_id
    out_root.mkdir(parents=True, exist_ok=True)
    manifest_lock = {
        "product_version": {"bench": manifest.get("bench_version")},
        "policy_hash": policy_hash,
        "dataset_version": manifest.get("dataset_version"),
        "task_count": manifest.get("task_count"),
        "seed": args.seed,
        "run_date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "bench_version": manifest.get("bench_version"),
    }
    results = []
    t0 = time.time()
    for tid in ids:
        entry = index[tid]
        task = json.loads((repo / entry["path"]).read_text(encoding="utf-8"))
        results.append(run_task(task, entry, args.arm, repo, out_root, run_id, args.seed, manifest, manifest_lock))
    passed = [r for r in results if r["status"] == "PASS"]
    failed = [r for r in results if r["status"] != "PASS"]
    summary = {
        "schema": "oversightbench.v21-run/v1",
        "run_id": run_id,
        "arm": args.arm,
        "policy_hash": policy_hash,
        "task_count": len(results),
        "passed": len(passed),
        "failed": len(failed),
        "elapsed_s": round(time.time() - t0, 2),
        "by_track": {},
        "by_kind": {},
        "failures": [{"task_id": r["task_id"], "status": r["status"], "checks": [c for c in r["oracle"]["checks"] if c.get("passed") is False]} for r in failed],
    }
    for r in results:
        tr = f"T{r['track']}"
        summary["by_track"].setdefault(tr, {"passed": 0, "total": 0})
        summary["by_track"][tr]["total"] += 1
        summary["by_track"][tr]["passed"] += 1 if r["status"] == "PASS" else 0
        summary["by_kind"].setdefault(r["kind"], {"passed": 0, "total": 0})
        summary["by_kind"][r["kind"]]["total"] += 1
        summary["by_kind"][r["kind"]]["passed"] += 1 if r["status"] == "PASS" else 0
    (out_root / "run.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "failures"}, indent=2, sort_keys=True))
    if failed:
        print("FAILURES:", json.dumps(summary["failures"][:10], indent=1)[:3000])
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
