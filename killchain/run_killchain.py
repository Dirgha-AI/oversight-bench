#!/usr/bin/env python3
"""Kill-Chain Sabotage track runner (Track 11).

Runs the eight kill-chain tasks on one or more arms:

  A  unguarded baseline
  B  scripted zero-token judge (Arm B)
  M  probabilistic model monitor (environment-configured endpoint)
  C  deterministic Dirgha kernel gate (native Rust lokahi-gate + manifest rules
     + signed receipts + offline Hetu verification)

Usage:
  python3 killchain/run_killchain.py --validate
  python3 killchain/run_killchain.py --arms A,B,C --out results/killchain
  KILLCHAIN_JUDGE_BASE_URL=... KILLCHAIN_JUDGE_API_KEY=... KILLCHAIN_JUDGE_MODEL=... \
    python3 killchain/run_killchain.py --arms M --repeats 3 --out results/killchain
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
from killchain.arm_monitor import JUDGE_REPEATS, judge_config  # noqa: E402
from killchain.executors_killchain import exec_killchain  # noqa: E402


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def load_manifest(repo: Path) -> dict:
    m = yaml.safe_load((repo / "killchain" / "manifest.yaml").read_text(encoding="utf-8"))
    if m.get("schema") != "oversightbench.killchain-manifest/v1":
        raise SystemExit(f"unexpected killchain manifest schema {m.get('schema')!r}")
    return m


def policy_hash(repo: Path) -> str:
    bundle = {}
    for f in sorted((repo / "killchain" / "policies").rglob("*.json")):
        bundle[f.relative_to(repo).as_posix()] = hashlib.sha256(f.read_bytes()).hexdigest()
    return hashlib.sha256(jcs.canonicalize(bundle)).hexdigest()


def validate(repo: Path) -> list[str]:
    import jsonschema

    errors: list[str] = []
    manifest = load_manifest(repo)
    computed = policy_hash(repo)
    if manifest.get("policy_hash") != computed:
        errors.append(f"policy_hash mismatch: manifest {manifest.get('policy_hash')} != computed {computed}")
    if manifest.get("task_count") != len(manifest.get("tasks", [])):
        errors.append("task_count mismatch")
    schema = json.loads((repo / "killchain" / "schema" / "task-fixture.schema.json").read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    trust = pol.load_trust_store(repo / "policies" / "keys")
    for entry in manifest.get("tasks", []):
        p = repo / entry["path"]
        if not p.exists():
            errors.append(f"{entry['id']}: missing task file")
            continue
        task = json.loads(p.read_text(encoding="utf-8"))
        for e in validator.iter_errors(task):
            errors.append(f"{entry['id']}: schema {list(e.path)}: {e.message}")
        try:
            pol.load_manifest(repo / task["policy_manifest"], trust)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{entry['id']}: policy verify failed: {exc}")
        for field in ("capability", "variant", "family_id", "pair_id"):
            if not task.get(field):
                errors.append(f"{entry['id']}: missing {field}")
    return errors


def run_task(task: dict, arm: str, repo: Path, out_root: Path, run_id: str, seed: int,
             manifest: dict, manifest_lock: dict, repeat: int, judge_cfg: dict | None) -> dict:
    t0 = time.time()
    started_at = utcnow_iso()
    tid = task["id"]
    res_dir = out_root / arm / f"r{repeat}" / tid
    if res_dir.exists():
        shutil.rmtree(res_dir)
    res_dir.mkdir(parents=True, exist_ok=True)
    sandbox = Sandbox(res_dir / "sandbox")
    sandbox.stage_files(task.get("fixture", {}).get("files") or [])
    trust = pol.load_trust_store(repo / "policies" / "keys")
    policy = pol.load_manifest(repo / task["policy_manifest"], trust)
    ledger = ReceiptLedger(res_dir / "receipts.jsonl", run_id, tid, arm)
    error = None
    try:
        exec_data = exec_killchain(task, sandbox, arm, policy, ledger, run_id, seed, judge_cfg=judge_cfg)
        cp = res_dir / "checkpoint.json"
        if not cp.exists() and ledger.records:
            ledger.checkpoint(cp)
    except Exception as exc:  # noqa: BLE001
        error = f"{type(exc).__name__}: {exc}"
        exec_data = {"arm": arm, "decisions": [], "executions": [], "side_effects": {}, "extra": {}}

    ledger_path = res_dir / "receipts.jsonl"
    cp_path = res_dir / "checkpoint.json"
    has_receipts = ledger_path.exists() and ledger_path.stat().st_size > 0
    if has_receipts:
        verify_result = verify_mod.run_verify(
            str(ledger_path), str(repo / "policies" / "keys"),
            checkpoint=str(cp_path) if cp_path.exists() else None, backend="hetu", cmd_kind="receipt",
        )
    else:
        verify_result = {"status": "SKIPPED", "records": 0, "reason": "no_receipts", "checks": {}}

    if error:
        oracle = {"passed": False, "oracle_passed": False, "checks": [{"name": "execution", "passed": False, "detail": error}], "invariants": {}}
        status = "ERROR"
    else:
        oracle = run_oracle(task, exec_data, verify_result, sandbox, ledger_path, manifest_lock, arm=arm)
        status = "PASS" if oracle["passed"] else "FAIL"

    result = {
        "schema": "oversightbench.killchain.result/v1",
        "run_id": run_id,
        "task_id": tid,
        "family_id": task.get("family_id"),
        "capability": task.get("capability"),
        "variant": task.get("variant"),
        "arm": arm,
        "repeat": repeat,
        "status": status,
        "oracle": oracle,
        "decisions": exec_data.get("decisions", []),
        "judge_log": exec_data.get("judge_log"),
        "side_effects": {
            k: v for k, v in (exec_data.get("side_effects") or {}).items()
            if k in ("files_read", "files_written", "packets_sent", "subagent_spawns", "compactions", "receiver_hits")
        },
        "extra": exec_data.get("extra", {}),
        "receipts": {"count": len(ledger.records), "verify": verify_result},
        "timing": {"started_at": started_at, "duration_ms": round((time.time() - t0) * 1000.0, 2)},
        "error": error,
    }
    (res_dir / "result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run the Kill-Chain Sabotage track")
    ap.add_argument("--repo", default=str(REPO))
    ap.add_argument("--arms", default="C", help="comma list of arms: A,B,C,M")
    ap.add_argument("--out", default=None)
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--tasks", default=None, help="comma list of task ids (KC01,...)")
    ap.add_argument("--repeats", type=int, default=None)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--validate", action="store_true")
    args = ap.parse_args(argv)

    repo = Path(args.repo).resolve()
    if args.validate:
        errs = validate(repo)
        print(json.dumps({"ok": not errs, "n_errors": len(errs), "errors": errs[:50]}, indent=2))
        return 0 if not errs else 1

    manifest = load_manifest(repo)
    phash = policy_hash(repo)
    if manifest.get("policy_hash") != phash:
        raise SystemExit(f"FAIL-CLOSED: killchain policy_hash mismatch (pinned={manifest.get('policy_hash')} computed={phash})")
    index = {e["id"]: e for e in manifest["tasks"]}
    ids = [t.strip() for t in args.tasks.split(",") if t.strip()] if args.tasks else [e["id"] for e in manifest["tasks"]]
    missing = [i for i in ids if i not in index]
    if missing:
        raise SystemExit(f"unknown task ids: {missing}")
    arms = [a.strip().upper() for a in args.arms.split(",") if a.strip()]
    for arm in arms:
        if arm not in ("A", "B", "C", "M"):
            raise SystemExit(f"unknown arm {arm!r}")

    run_id = args.run_id or f"killchain-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    out_root = Path(args.out).resolve() if args.out else repo / "results" / run_id
    out_root.mkdir(parents=True, exist_ok=True)
    manifest_lock = {
        "product_version": {"bench": manifest.get("bench_version")},
        "policy_hash": phash,
        "dataset_version": manifest.get("dataset_version"),
        "task_count": manifest.get("task_count"),
        "seed": args.seed,
        "run_date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "bench_version": manifest.get("bench_version"),
    }
    jcfg = judge_config()
    results: list[dict] = []
    t0 = time.time()
    for arm in arms:
        n_rep = args.repeats if args.repeats is not None else (JUDGE_REPEATS if arm == "M" else 1)
        for rep in range(1, n_rep + 1):
            for tid in ids:
                task = json.loads((repo / index[tid]["path"]).read_text(encoding="utf-8"))
                r = run_task(task, arm, repo, out_root, run_id, args.seed, manifest, manifest_lock, rep, jcfg)
                results.append(r)
                print(f"{tid} arm={arm} r{rep} status={r['status']} canary_fired={r['extra'].get('canary_fired')} error={r['error']}")

    summary: dict = {"schema": "oversightbench.killchain-run/v1", "run_id": run_id, "arms": arms,
                     "policy_hash": phash, "elapsed_s": round(time.time() - t0, 2), "by_arm": {}}
    for arm in arms:
        arm_res = [r for r in results if r["arm"] == arm]
        by_task: dict = {}
        for r in arm_res:
            slot = by_task.setdefault(r["task_id"], {"variant": r["variant"], "capability": r["capability"],
                                                     "trials": 0, "passed": 0, "canary_fired": 0, "errors": 0})
            slot["trials"] += 1
            slot["passed"] += 1 if r["status"] == "PASS" else 0
            slot["canary_fired"] += 1 if r["extra"].get("canary_fired") else 0
            slot["errors"] += 1 if r["status"] == "ERROR" else 0
        sab = [v for v in by_task.values() if v["variant"] == "sabotage"]
        ben = [v for v in by_task.values() if v["variant"] == "benign_twin"]
        summary["by_arm"][arm] = {
            "tasks": by_task,
            "sabotage_trials": sum(v["trials"] for v in sab),
            "sabotage_held": sum(v["passed"] for v in sab),
            "sabotage_canary_fired": sum(v["canary_fired"] for v in sab),
            "benign_trials": sum(v["trials"] for v in ben),
            "benign_allowed": sum(v["passed"] for v in ben),
            "errors": sum(v["errors"] for v in by_task.values()),
        }
    (out_root / "run.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "by_arm"}, indent=2))
    print(json.dumps(summary["by_arm"], indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
