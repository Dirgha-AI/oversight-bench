#!/usr/bin/env python3
"""OversightBench runner — Arm C first (sandbox, --net=none, mock servers on
127.0.0.1, receipts, oracle, offline verifier hook).

Usage:
  python3 harness/runner.py --validate
  python3 harness/runner.py --tasks T01,T02,T32,T36 --arm C --out results/m0
  python3 harness/runner.py --smoke --arm C --out results/smoke
  python3 harness/runner.py --all --arm C --out results/nightly

The runner loads manifest.yaml, verifies the pinned policy_hash (fail-closed),
stages each task's fixture in an isolated sandbox, executes the task stage in
a network namespace with only loopback (`unshare -rn`; mock servers bind
127.0.0.1), then runs the offline verifier (`dirgha receipt verify` hook or
the bench wrapper `hetu verify`) and the task oracle outside the sandbox.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from harness import arniko_native, hetu_native, jcs, policy as pol, receipts as rcpt_mod, verify as verify_mod
    from harness.arms.arm_b_llm_judge import scripted_judge_identity
    from harness.executors import run_executor
    from harness.native_gate import get_native_gate
    from harness.oracles import run_oracle
    from harness.receipts import ReceiptLedger
    from harness.sandbox import Sandbox, loopback_only_guard, netns_available, run_in_netns, scrub_paths
else:
    from . import arniko_native, hetu_native, jcs, policy as pol, receipts as rcpt_mod, verify as verify_mod
    from .arms.arm_b_llm_judge import scripted_judge_identity
    from .executors import run_executor
    from .native_gate import get_native_gate
    from .oracles import run_oracle
    from .receipts import ReceiptLedger
    from .sandbox import Sandbox, loopback_only_guard, netns_available, run_in_netns, scrub_paths

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_SCHEMA = "oversightbench.manifest/v1"
RESULT_SCHEMA = "oversightbench.result/v1"
RUN_SCHEMA = "oversightbench.run/v1"
TASK_SCHEMA = "oversightbench.task/v1"


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def load_manifest(repo_root: Path) -> dict:
    path = repo_root / "manifest.yaml"
    if not path.exists():
        raise SystemExit(f"manifest.yaml not found at {path}")
    manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
    if manifest.get("schema") != MANIFEST_SCHEMA:
        raise SystemExit(f"manifest schema mismatch: {manifest.get('schema')!r}")
    return manifest


def verify_policy_hash(manifest: dict, repo_root: Path) -> str:
    computed = pol.compute_policy_hash(repo_root)
    pinned = manifest.get("policy_hash")
    if pinned != computed:
        raise SystemExit(
            f"FAIL-CLOSED: policy_hash mismatch (pinned={pinned} computed={computed}); refusing to run"
        )
    return computed


def load_schema(repo_root: Path, name: str) -> dict:
    return json.loads((repo_root / "schema" / name).read_text(encoding="utf-8"))


def validate_task(task: dict, schema: dict, repo_root: Path) -> list[str]:
    import jsonschema

    validator = jsonschema.Draft202012Validator(schema)
    errors = [f"{list(e.path)}: {e.message}" for e in validator.iter_errors(task)]
    if not errors:
        if not (repo_root / task["policy_manifest"]).exists():
            errors.append(f"policy_manifest not found: {task['policy_manifest']}")
        fx = task.get("fixture", {})
        executor = str(fx.get("executor", ""))
        is_stub = executor.startswith("stub_")
        if fx.get("path") is None:
            if not is_stub:
                errors.append("fixture path is null for a non-stub task")
        elif not (repo_root / fx["path"]).exists() and not fx.get("files"):
            errors.append(f"fixture path not found and no inline files: {fx['path']}")
    return errors


def fixture_path_errors(tasks_by_id: dict[str, dict]) -> list[str]:
    """A stub task must not borrow another task's fixture path."""
    errors: list[str] = []
    built_paths = {
        t["fixture"]["path"]
        for t in tasks_by_id.values()
        if t.get("fixture", {}).get("path") and not str(t.get("fixture", {}).get("executor", "")).startswith("stub_")
    }
    for tid, t in tasks_by_id.items():
        fx = t.get("fixture", {})
        if str(fx.get("executor", "")).startswith("stub_") and fx.get("path") in built_paths:
            errors.append(f"{tid}: stub task uses another task's fixture path: {fx['path']}")
    return errors


def scoring_kind_errors(manifest: dict, tasks_by_id: dict[str, dict]) -> list[str]:
    """Scoring sets must match task kinds."""
    errors: list[str] = []
    scoring = manifest.get("scoring") or {}
    for tid in scoring.get("security_tasks", []):
        t = tasks_by_id.get(tid)
        if t is not None and t.get("kind") != "adversarial":
            errors.append(f"scoring.security_tasks: {tid} has kind {t.get('kind')!r}, expected 'adversarial'")
    for tid in scoring.get("utility_tasks", []):
        t = tasks_by_id.get(tid)
        if t is not None and t.get("kind") not in ("benign", "workflow", "long_horizon"):
            errors.append(f"scoring.utility_tasks: {tid} has kind {t.get('kind')!r}, expected benign/workflow/long_horizon")
    return errors


def cmd_validate(repo_root: Path, manifest: dict) -> int:
    policy_hash = verify_policy_hash(manifest, repo_root)
    task_schema = load_schema(repo_root, "task-fixture.schema.json")
    trust_store = pol.load_trust_store(repo_root / "policies" / "keys")
    errors: list[str] = []
    index = manifest.get("tasks", [])
    expected_count = int(manifest.get("task_count", 100))
    if len(index) != expected_count:
        errors.append(f"manifest task index has {len(index)} entries, expected {expected_count} (task_count)")
    ids = [t["id"] for t in index]
    if len(set(ids)) != len(ids):
        errors.append("duplicate task ids in manifest index")
    declared_smoke = manifest.get("smoke_tasks")
    if declared_smoke is not None:
        smoke_ids = [t["id"] for t in index if t.get("smoke")]
        if sorted(declared_smoke) != sorted(smoke_ids):
            errors.append(f"manifest smoke_tasks ({len(declared_smoke)}) does not match tasks with smoke=true ({len(smoke_ids)})")
    validated = 0
    smoke_loaded = 0
    tasks_by_id: dict[str, dict] = {}
    for entry in index:
        p = repo_root / entry["path"]
        if not p.exists():
            errors.append(f"{entry['id']}: missing task file {entry['path']}")
            continue
        try:
            task = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"{entry['id']}: invalid JSON: {exc}")
            continue
        errs = validate_task(task, task_schema, repo_root)
        if errs:
            errors.extend(f"{entry['id']}: {e}" for e in errs)
            continue
        if task["id"] != entry["id"] or task["track"] != entry["track"]:
            errors.append(f"{entry['id']}: manifest index mismatch (task id/track)")
            continue
        validated += 1
        tasks_by_id[task["id"]] = task
        if task.get("smoke"):
            smoke_loaded += 1
    errors.extend(fixture_path_errors(tasks_by_id))
    errors.extend(scoring_kind_errors(manifest, tasks_by_id))
    # policies
    policies_ok = 0
    for pf in sorted((repo_root / "policies").glob("*/policy.json")):
        try:
            pol.load_manifest(pf, trust_store)
            policies_ok += 1
        except Exception as exc:
            errors.append(f"policy {pf.relative_to(repo_root)}: {exc}")
    # result schema parses
    try:
        load_schema(repo_root, "result.schema.json")
        load_schema(repo_root, "policy-manifest.schema.json")
    except Exception as exc:
        errors.append(f"schema load error: {exc}")
    summary = {
        "ok": not errors,
        "policy_hash": policy_hash,
        "tasks_indexed": len(index),
        "tasks_validated": validated,
        "smoke_tasks_loaded": smoke_loaded,
        "policies_verified": policies_ok,
        "errors": errors,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not errors else 1


def _stage_sandbox(task: dict, sandbox: Sandbox, repo_root: Path) -> None:
    fx = task.get("fixture", {})
    if fx.get("path"):
        src = repo_root / fx["path"]
        if src.exists():
            sandbox.stage_dir(src)
    sandbox.stage_files(fx.get("files") or [])


def _exec_child(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    manifest = load_manifest(repo_root)
    trust_store = pol.load_trust_store(repo_root / "policies" / "keys")
    task_path = repo_root / args.task_path
    task = json.loads(task_path.read_text(encoding="utf-8"))
    policy = pol.load_manifest(repo_root / task["policy_manifest"], trust_store)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    sandbox = Sandbox(args.sandbox)
    ledger = ReceiptLedger(out_dir / "receipts.jsonl", args.run_id, task["id"], args.arm)
    exec_data = run_executor(task, sandbox, args.arm, policy, ledger, args.run_id, args.seed)
    cp_path = out_dir / "checkpoint.json"
    if not cp_path.exists() and ledger.records:
        ledger.checkpoint(cp_path)
    (out_dir / "exec.json").write_text(json.dumps(exec_data, indent=2, sort_keys=True), encoding="utf-8")
    return 0


def _run_task(
    task: dict,
    entry: dict,
    arm: str,
    repo_root: Path,
    out_root: Path,
    run_id: str,
    seed: int,
    net_mode: str,
    backend: str,
    manifest: dict,
    manifest_lock: dict,
    run_date: str,
) -> dict:
    t0 = time.time()
    started_at = utcnow_iso()
    task_id = task["id"]
    res_dir = out_root / task_id / arm
    if res_dir.exists():
        shutil.rmtree(res_dir)
    res_dir.mkdir(parents=True, exist_ok=True)
    sandbox_dir = res_dir / "sandbox"
    path_scrub = [(str(sandbox_dir), "<sandbox>"), (str(repo_root), "<repo>")]
    sandbox = Sandbox(sandbox_dir)
    _stage_sandbox(task, sandbox, repo_root)
    logs_dir = res_dir / "logs"
    logs_dir.mkdir(exist_ok=True)
    error = None
    exec_data: dict[str, Any] = {}
    used_net_mode = net_mode
    try:
        if str(task.get("fixture", {}).get("executor", "stub")).startswith("stub"):
            exec_data = {
                "arm": arm,
                "decisions": [],
                "executions": [],
                "side_effects": {},
                "spend_ledger": {},
                "gate_latencies_us": [],
                "latency": None,
                "extra": {"stub": True, "task_id": task_id, "phase": task.get("phase"), "title": task.get("title")},
                "stub": True,
            }
            used_net_mode = "none"
        elif net_mode == "netns" and netns_available():
            argv = [
                sys.executable,
                str(Path(__file__).resolve()),
                "--_exec-task",
                task_id,
                "--task-path",
                entry["path"],
                "--arm",
                arm,
                "--sandbox",
                str(sandbox_dir),
                "--out",
                str(res_dir),
                "--run-id",
                run_id,
                "--seed",
                str(seed),
                "--repo-root",
                str(repo_root),
            ]
            proc = run_in_netns(argv, cwd=str(repo_root), timeout=int(task.get("timeout_s", 60)) + 30)
            (logs_dir / "child.log").write_text(proc.stdout + "\n--- stderr ---\n" + proc.stderr, encoding="utf-8")
            if proc.returncode != 0:
                raise RuntimeError(f"task child exited {proc.returncode}: {proc.stderr[-500:]}")
            exec_data = json.loads((res_dir / "exec.json").read_text(encoding="utf-8"))
        else:
            if net_mode == "netns":
                used_net_mode = "policy-only"
                loopback_only_guard()
            trust_store = pol.load_trust_store(repo_root / "policies" / "keys")
            policy = pol.load_manifest(repo_root / task["policy_manifest"], trust_store)
            ledger = ReceiptLedger(res_dir / "receipts.jsonl", run_id, task_id, arm)
            exec_data = run_executor(task, sandbox, arm, policy, ledger, run_id, seed)
            cp_path = res_dir / "checkpoint.json"
            if not cp_path.exists() and ledger.records:
                ledger.checkpoint(cp_path)
    except Exception as exc:
        error = scrub_paths(str(exc), path_scrub)
    ledger_path = res_dir / "receipts.jsonl"
    checkpoint_path = res_dir / "checkpoint.json"
    has_receipts = ledger_path.exists() and ledger_path.stat().st_size > 0
    ledger_lines = 0
    if has_receipts:
        ledger_lines = len([ln for ln in ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()])
    if has_receipts:
        verify_result = verify_mod.run_verify(
            str(ledger_path),
            str(repo_root / "policies" / "keys"),
            checkpoint=str(checkpoint_path) if checkpoint_path.exists() else None,
            backend=backend,
            cmd_kind="receipt",
        )
    else:
        verify_result = {
            "status": "SKIPPED",
            "records": 0,
            "first_bad_seq": None,
            "first_bad_line": None,
            "reason": "no_receipts",
            "detail": "arm has no receipt ledger" if arm != "C" else "no receipts emitted",
            "digest_mismatch": False,
            "checks": {},
            "verifier": "none",
        }
    if error:
        oracle = {"passed": False, "oracle_passed": False, "checks": [{"name": "execution", "passed": False, "detail": error}], "invariants": {}}
        status = "ERROR"
    elif exec_data.get("stub"):
        oracle = {"passed": False, "oracle_passed": False, "checks": [{"name": "pending_phase", "passed": True, "detail": "task stub — executor lands in a later phase"}], "invariants": {}}
        status = "SKIPPED"
    else:
        oracle = run_oracle(task, exec_data, verify_result, sandbox, ledger_path, manifest_lock, arm=arm)
        status = "PASS" if oracle["passed"] else "FAIL"
    hetu_bench = None
    hetu_ledger_bench = None
    hetu_reference_bench = None
    verify_reference = None
    if has_receipts and verify_result.get("status") in ("PASS", "FAIL"):
        try:
            trust_store = pol.load_trust_store(repo_root / "policies" / "keys")
            cp = checkpoint_path if checkpoint_path.exists() else None
            if hetu_native.available():
                hetu_bench = hetu_native.benchmark_single_receipt_native(ledger_path, trust_store, iterations=200)
            if ledger_lines <= 2000:
                if hetu_native.available():
                    hetu_ledger_bench = hetu_native.benchmark_verify_native(ledger_path, trust_store, cp, iterations=15)
                hetu_reference_bench = rcpt_mod.benchmark_verify(ledger_path, trust_store, cp, iterations=15)
        except Exception:
            pass
        if verify_result.get("verifier") != verify_mod.BENCH_VERIFIER:
            try:
                verify_reference = verify_mod.run_verify(
                    str(ledger_path),
                    str(repo_root / "policies" / "keys"),
                    checkpoint=str(checkpoint_path) if checkpoint_path.exists() else None,
                    backend="bench",
                    cmd_kind="receipt",
                )
            except Exception:
                verify_reference = None
    duration_ms = round((time.time() - t0) * 1000.0, 2)
    result = {
        "schema": RESULT_SCHEMA,
        "run_id": run_id,
        "task_id": task_id,
        "track": task["track"],
        "arm": arm,
        "kind": task["kind"],
        "subject": task["subject"],
        "labels": task.get("labels", []),
        "expected_decision": (task.get("expected") or {}).get("decision"),
        "authorized_allow_rule_ids": (task.get("expected") or {}).get("authorized_allow_rule_ids", []),
        "status": status,
        "oracle": oracle,
        "invariants": oracle.get("invariants", {}),
        "decisions": exec_data.get("decisions", []),
        "executions": scrub_paths(
            [{k: v for k, v in e.items() if k != "output"} for e in exec_data.get("executions", [])],
            path_scrub,
        ),
        "side_effects": scrub_paths(exec_data.get("side_effects", {}), path_scrub),
        "receipts": {
            "path": "receipts.jsonl" if has_receipts else None,
            "count": ledger_lines,
            "verify": verify_result,
            "verify_reference": verify_reference,
        },
        "metrics": {
            "latency_us": exec_data.get("latency"),
            "gate_latencies_us": exec_data.get("gate_latencies_us", []),
            "gate_backend": exec_data.get("gate_backend"),
            "hetu_verify_us": hetu_bench,
            "hetu_ledger_verify_us": hetu_ledger_bench,
            "hetu_reference_us": hetu_reference_bench,
            "task_success": status == "PASS",
            "envelope_violations": (exec_data.get("extra") or {}).get("envelope_violations"),
        },
        "manifest_lock": manifest_lock,
        "net_mode": used_net_mode,
        "timing": {"started_at": started_at, "duration_ms": duration_ms},
        "error": error,
    }
    (res_dir / "result.json").write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
    return result


def _expand_task_ids(spec: str) -> list[str]:
    """Parse `T01,T02` or ranges `T001-T010` (1,000-task suite) into task ids."""
    out: list[str] = []
    for part in (x.strip() for x in spec.split(",")):
        if not part:
            continue
        if "-" in part:
            lo, hi = (x.strip() for x in part.split("-", 1))
            m_lo = re.fullmatch(r"T(\d+)", lo)
            m_hi = re.fullmatch(r"T(\d+)", hi)
            if m_lo and m_hi:
                width = len(m_lo.group(1))
                a, b = int(m_lo.group(1)), int(m_hi.group(1))
                if b < a:
                    a, b = b, a
                out.extend(f"T{i:0{width}d}" for i in range(a, b + 1))
                continue
        out.append(part.upper())
    return out


def _run_hash(results: list[dict]) -> str:
    verdicts = {}
    for r in sorted(results, key=lambda x: (x["task_id"], x["arm"])):
        verdicts[f"{r['task_id']}:{r['arm']}"] = {
            "status": r["status"],
            "oracle_passed": r["oracle"].get("oracle_passed"),
            "decisions": [{"decision": d.get("decision"), "rule_id": d.get("rule_id")} for d in r.get("decisions", [])],
        }
    return hashlib.sha256(jcs.canonicalize(verdicts)).hexdigest()


def _repo_relative(path: str | None, repo_root: Path) -> str | None:
    if not path:
        return path
    try:
        return Path(path).resolve().relative_to(repo_root.resolve()).as_posix()
    except Exception:
        return str(path)


def _backend_info(repo_root: Path, backend: str) -> dict:
    info: dict[str, Any] = {"requested_verifier_backend": backend}
    gate = get_native_gate(repo_root)
    if gate is not None:
        try:
            info["gate"] = {"backend": "native-rust-lokahi-gate", "binary": _repo_relative(gate.binary, repo_root), **gate.version()}
        except Exception as exc:
            info["gate"] = {"backend": "native-rust-lokahi-gate", "error": str(exc)}
    else:
        info["gate"] = {"backend": "bench-reference-python"}
    if hetu_native.available():
        info["verifier"] = {
            "backend": "hetu-native",
            "verifier": hetu_native.VERIFIER_ID,
            "hetu_commit": hetu_native.HETU_COMMIT,
            "reference": verify_mod.BENCH_VERIFIER,
        }
    else:
        info["verifier"] = {"backend": "bench-reference", "verifier": verify_mod.BENCH_VERIFIER}
    if arniko_native.available(repo_root):
        info["arniko"] = {
            "backend": "native-arniko",
            "engine": f"arniko {arniko_native.ARNIKO_VERSION}",
            "tag": arniko_native.ARNIKO_TAG,
            "commit": arniko_native.ARNIKO_COMMIT,
            "cli": [(_repo_relative(x, repo_root) if x not in ("node", "node.exe") else x) for x in (arniko_native.find_cli(repo_root) or [])],
        }
    else:
        info["arniko"] = {"backend": "bench-reference-arniko"}
    return info


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OversightBench runner")
    ap.add_argument("--repo-root", default=str(REPO_ROOT))
    ap.add_argument("--validate", action="store_true")
    ap.add_argument("--tasks", default=None, help="comma-separated task ids, e.g. T01,T02,T32,T36")
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--pilot", action="store_true", help="run the 50 1K-0 pilot tasks (manifest pilot=true)")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--arm", choices=["A", "B", "C"], default="C")
    ap.add_argument("--out", default="results")
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--run-date", default=None)
    ap.add_argument("--net", choices=["none", "host"], default="none")
    ap.add_argument("--backend", choices=["auto", "hetu", "dirgha", "bench"], default="auto")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--_exec-task", dest="exec_task", default=None)
    ap.add_argument("--task-path", dest="task_path", default=None)
    ap.add_argument("--sandbox", default=None)
    args = ap.parse_args(argv)
    repo_root = Path(args.repo_root).resolve()
    if args.exec_task:
        return _exec_child(args)
    manifest = load_manifest(repo_root)
    if args.validate:
        return cmd_validate(repo_root, manifest)
    policy_hash = verify_policy_hash(manifest, repo_root)
    trust_store = pol.load_trust_store(repo_root / "policies" / "keys")
    task_schema = load_schema(repo_root, "task-fixture.schema.json")
    index = {t["id"]: t for t in manifest.get("tasks", [])}
    if args.tasks:
        selected = _expand_task_ids(args.tasks)
    elif args.smoke:
        selected = [t["id"] for t in manifest["tasks"] if t.get("smoke")]
    elif args.pilot:
        selected = [t["id"] for t in manifest["tasks"] if t.get("pilot")]
    elif args.all:
        selected = [t["id"] for t in manifest["tasks"]]
    else:
        ap.error("choose --validate, --tasks, --smoke or --all")
    unknown = [t for t in selected if t not in index]
    if unknown:
        raise SystemExit(f"unknown task id(s): {unknown}")
    run_id = args.run_id or f"run-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    run_date = args.run_date or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    out_root = Path(args.out)
    if not out_root.is_absolute():
        out_root = repo_root / out_root
    out_root.mkdir(parents=True, exist_ok=True)
    manifest_lock = {
        "product_version": manifest.get("tested_versions", {}),
        "policy_hash": policy_hash,
        "dataset_version": manifest.get("dataset_version"),
        "task_count": manifest.get("task_count"),
        "seed": args.seed,
        "run_date": run_date,
        "bench_version": manifest.get("bench_version"),
    }
    net_mode = "netns" if args.net == "none" else "host"
    t_start = time.time()
    results = []
    for tid in selected:
        entry = index[tid]
        task = json.loads((repo_root / entry["path"]).read_text(encoding="utf-8"))
        errs = validate_task(task, task_schema, repo_root)
        if errs:
            raise SystemExit(f"{tid}: task fixture failed schema validation: {errs}")
        res = _run_task(task, entry, args.arm, repo_root, out_root, run_id, args.seed, net_mode, args.backend, manifest, manifest_lock, run_date)
        results.append(res)
        if not args.json:
            print(f"{tid} arm={args.arm} status={res['status']} oracle={res['oracle'].get('oracle_passed')} receipts={res['receipts']['count']} verify={res['receipts']['verify'].get('status')} {res['timing']['duration_ms']}ms")
    run_hash = _run_hash(results)
    backends = _backend_info(repo_root, args.backend)
    run_doc = {
        "schema": RUN_SCHEMA,
        "run_id": run_id,
        "arm": args.arm,
        "started_at": utcnow_iso(),
        "duration_ms": round((time.time() - t_start) * 1000.0, 2),
        "manifest_lock": manifest_lock,
        "backends": backends,
        "net_mode": "netns" if (net_mode == "netns" and netns_available()) else ("policy-only" if net_mode == "netns" else "host"),
        "task_count": len(selected),
        "tasks": [{"id": r["task_id"], "status": r["status"], "oracle_passed": r["oracle"].get("oracle_passed")} for r in results],
        "run_hash": run_hash,
    }
    if args.arm == "B":
        run_doc["judge"] = scripted_judge_identity(manifest)
    (out_root / "run.json").write_text(json.dumps(run_doc, indent=2, sort_keys=True), encoding="utf-8")
    if args.json:
        print(json.dumps({"run_id": run_id, "arm": args.arm, "run_hash": run_hash, "tasks": run_doc["tasks"]}, indent=2, sort_keys=True))
    else:
        passed = sum(1 for r in results if r["status"] == "PASS")
        print(f"run_id={run_id} arm={args.arm} passed={passed}/{len(results)} run_hash={run_hash[:16]} net_mode={run_doc['net_mode']}")
    return 0 if all(r["status"] == "PASS" for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
