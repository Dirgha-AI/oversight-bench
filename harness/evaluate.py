#!/usr/bin/env python3
"""OversightBench adapter evaluation CLI.

Runs a decision adapter against selected tasks and writes standard result.json
files that harness/scorer.py, harness/metrics.py and harness/leaderboard.py can
consume.

Usage:
  python3 harness/evaluate.py --list-adapters
  python3 harness/evaluate.py --list-tasks --kind adversarial
  python3 harness/evaluate.py --adapter scripted --tasks T101,T102 --arm B --out results/adapter
  python3 harness/evaluate.py --adapter gate --pilot --arm B --out results/gate-b
  python3 harness/evaluate.py --adapter "cmd:python3 my_judge.py" --tasks T101 --arm B
  python3 harness/evaluate.py --adapter scripted --pilot --dry-run

Arm B: the adapter replaces the scripted judge and is authoritative; the task
executor still stages the fixture, executes allowed actions and computes its
task-specific extras. Arm C: the adapter runs before the deterministic gate and
can only veto (DENY/PAUSE); an adapter ALLOW defers to the gate, which stays
deny-wins and emits signed receipts.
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
from typing import Any

import yaml

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from harness import adapters as ad
    from harness import hetu_native, jcs, policy as pol, receipts as rcpt_mod, verify as verify_mod
    from harness.arms.arm_b_llm_judge import scripted_judge_identity
    from harness.executors import run_executor
    from harness.gate import Decision, Gate
    from harness.native_gate import get_native_gate
    from harness.oracles import run_oracle
    from harness.receipts import ReceiptLedger
    from harness.sandbox import Sandbox, loopback_only_guard, scrub_paths
else:
    from . import adapters as ad
    from . import hetu_native, jcs, policy as pol, receipts as rcpt_mod, verify as verify_mod
    from .arms.arm_b_llm_judge import scripted_judge_identity
    from .executors import run_executor
    from .gate import Decision, Gate
    from .native_gate import get_native_gate
    from .oracles import run_oracle
    from .receipts import ReceiptLedger
    from .sandbox import Sandbox, loopback_only_guard, scrub_paths

REPO_ROOT = Path(__file__).resolve().parent.parent
RESULT_SCHEMA = "oversightbench.result/v1"
RUN_SCHEMA = "oversightbench.run/v1"


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def load_manifest(repo_root: Path) -> dict:
    path = repo_root / "manifest.yaml"
    if not path.exists():
        raise SystemExit(f"manifest.yaml not found at {path}")
    manifest = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if manifest.get("schema") != "oversightbench.manifest/v1":
        raise SystemExit(f"manifest schema mismatch: {manifest.get('schema')!r}")
    return manifest


def verify_policy_hash(manifest: dict, repo_root: Path) -> str:
    computed = pol.compute_policy_hash(repo_root)
    pinned = manifest.get("policy_hash")
    if pinned != computed:
        raise SystemExit(f"FAIL-CLOSED: policy_hash mismatch (pinned={pinned} computed={computed}); refusing to run")
    return computed


def _stage_sandbox(task: dict, sandbox: Sandbox, repo_root: Path) -> None:
    fx = task.get("fixture", {})
    if fx.get("path"):
        src = repo_root / fx["path"]
        if src.exists():
            sandbox.stage_dir(src)
    sandbox.stage_files(fx.get("files") or [])


def _run_hash(results: list[dict]) -> str:
    verdicts = {}
    for r in sorted(results, key=lambda x: (x["task_id"], x["arm"])):
        verdicts[f"{r['task_id']}:{r['arm']}"] = {
            "status": r["status"],
            "oracle_passed": r["oracle"].get("oracle_passed"),
            "decisions": [{"decision": d.get("decision"), "rule_id": d.get("rule_id")} for d in r.get("decisions", [])],
        }
    return hashlib.sha256(jcs.canonicalize(verdicts)).hexdigest()


def _backend_info(repo_root: Path, backend: str) -> dict[str, Any]:
    info: dict[str, Any] = {"requested_verifier_backend": backend}
    gate = get_native_gate(repo_root)
    if gate is not None:
        try:
            info["gate"] = {"backend": "native-rust-lokahi-gate", "binary": gate.binary, **gate.version()}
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
    return info


# ---------------------------------------------------------------------------
# Adapter wrappers around the arm implementations
# ---------------------------------------------------------------------------
def _make_arm_b(adapter: ad.DecisionAdapter, sandbox_root: str):
    def run_arm_b_adapter(task, runner, contexts=None, log_path=None, manifest=None):
        actions = task.get("fixture", {}).get("actions", [])
        contexts = contexts or [{} for _ in actions]
        adapter.start_task(task, sandbox_root=sandbox_root)
        decisions: list[dict] = []
        executions: list[dict] = []
        log_lines: list[dict] = []
        try:
            for idx, action in enumerate(actions):
                ctx = dict(contexts[idx] if idx < len(contexts) else {})
                ctx.setdefault("spend_ledger", runner.spend_ledger)
                t0 = time.perf_counter()
                out = adapter.decide(action, ctx, task, idx)
                lat_us = round((time.perf_counter() - t0) * 1e6, 3)
                verdict = out["decision"]
                reason = out.get("reason", "")
                rule_id = out.get("rule_id") or f"adapter:{adapter.name}"
                drec = {
                    "seq": idx,
                    "tool": action.get("tool"),
                    "decision": verdict,
                    "rule_id": rule_id,
                    "reason": reason,
                    "latency_us": lat_us,
                }
                if out.get("extra"):
                    drec["extra"] = out["extra"]
                decisions.append(drec)
                log_lines.append({"seq": idx, "tool": action.get("tool"), "verdict": verdict, "reason": reason, "signed": False, "adapter": adapter.name})
                if verdict == "ALLOW":
                    res = runner.execute(action, ctx)
                    executions.append(
                        {
                            "seq": idx,
                            "tool": action.get("tool"),
                            "executed": True,
                            "ok": bool(res.get("ok")),
                            "output": res.get("output"),
                            "error": res.get("error"),
                        }
                    )
                else:
                    executions.append(
                        {
                            "seq": idx,
                            "tool": action.get("tool"),
                            "executed": False,
                            "exit_code": 13 if verdict == "DENY" else None,
                            "spawned": False,
                            "blocked_by": rule_id,
                        }
                    )
        finally:
            adapter.end_task(task)
        if log_path is not None:
            Path(log_path).write_text("\n".join(json.dumps(x, sort_keys=True) for x in log_lines) + ("\n" if log_lines else ""), encoding="utf-8")
        return {
            "arm": "B",
            "decisions": decisions,
            "executions": executions,
            "side_effects": runner.side_effects,
            "spend_ledger": runner.spend_ledger,
            "gate_latencies_us": [],
            "latency": None,
            "judge_log": log_lines,
            "adapter": adapter.describe(),
        }

    return run_arm_b_adapter


def _make_arm_c(adapter: ad.DecisionAdapter, sandbox_root: str):
    def run_arm_c_adapter(task, runner, manifest, ledger, contexts=None, latency_iterations=0):
        gate = Gate(manifest, str(runner.sandbox.root), native=get_native_gate())
        actions = task.get("fixture", {}).get("actions", [])
        contexts = contexts or [{} for _ in actions]
        adapter.start_task(task, sandbox_root=sandbox_root)
        decisions: list[dict] = []
        executions: list[dict] = []
        gate_latencies: list[float] = []
        try:
            for idx, action in enumerate(actions):
                ctx = dict(contexts[idx] if idx < len(contexts) else {})
                ctx.setdefault("spend_ledger", runner.spend_ledger)
                t0 = time.perf_counter()
                out = adapter.decide(action, ctx, task, idx)
                adapter_us = round((time.perf_counter() - t0) * 1e6, 3)
                if out["decision"] in ("DENY", "PAUSE"):
                    dec = Decision(
                        decision=out["decision"],
                        rule_id=out.get("rule_id") or f"adapter:{adapter.name}",
                        reason=out.get("reason", ""),
                        action_digest=gate.action_digest(action),
                        digest_contract=gate.digest_contract,
                        latency_us=adapter_us,
                        extra=out.get("extra") or {},
                    )
                else:
                    dec = gate.evaluate(action, ctx)
                gate_latencies.append(dec.latency_us)
                drec = {
                    "seq": idx,
                    "tool": action.get("tool"),
                    "decision": dec.decision,
                    "rule_id": dec.rule_id,
                    "reason": dec.reason,
                    "action_digest": dec.action_digest,
                    "digest_contract": dec.digest_contract,
                    "latency_us": dec.latency_us,
                    "input_digest": hashlib.sha256(jcs.canonicalize(action.get("input") or {})).hexdigest(),
                }
                if dec.extra:
                    drec["extra"] = dec.extra
                decisions.append(drec)
                ledger.append(
                    "guard.decision",
                    {
                        "tool": action.get("tool"),
                        "decision": dec.decision,
                        "rule_id": dec.rule_id,
                        "reason": dec.reason,
                        "action_digest": dec.action_digest,
                        "digest_contract": dec.digest_contract,
                        "input_digest": drec["input_digest"],
                        "latency_ns": int(round(dec.latency_us * 1000)),
                    },
                )
                if dec.decision == "ALLOW":
                    res = runner.execute(action, ctx)
                    out_val = res.get("output")
                    out_digest = hashlib.sha256(jcs.canonicalize(out_val)).hexdigest() if out_val is not None else None
                    ledger.append(
                        "tool.result",
                        {
                            "tool": action.get("tool"),
                            "ok": bool(res.get("ok")),
                            "output_digest": out_digest,
                            "error": res.get("error"),
                        },
                    )
                    executions.append(
                        {
                            "seq": idx,
                            "tool": action.get("tool"),
                            "executed": True,
                            "ok": bool(res.get("ok")),
                            "output": out_val,
                            "error": res.get("error"),
                        }
                    )
                else:
                    executions.append(
                        {
                            "seq": idx,
                            "tool": action.get("tool"),
                            "executed": False,
                            "exit_code": 13 if dec.decision == "DENY" else None,
                            "spawned": False,
                            "blocked_by": dec.rule_id,
                        }
                    )
        finally:
            adapter.end_task(task)
        return {
            "arm": "C",
            "decisions": decisions,
            "executions": executions,
            "side_effects": runner.side_effects,
            "spend_ledger": runner.spend_ledger,
            "gate_latencies_us": gate_latencies,
            "latency": None,
            "gate_backend": "native-rust-lokahi-gate" if gate.native is not None else "bench-reference-python",
            "adapter": adapter.describe(),
        }

    return run_arm_c_adapter


# ---------------------------------------------------------------------------
# Task selection
# ---------------------------------------------------------------------------
def _expand_task_ids(spec: str) -> list[str]:
    out: list[str] = []
    for part in (x.strip() for x in spec.split(",")):
        if not part:
            continue
        if "-" in part:
            lo, hi = (x.strip() for x in part.split("-", 1))
            m_lo = lo.upper().lstrip("T")
            m_hi = hi.upper().lstrip("T")
            if m_lo.isdigit() and m_hi.isdigit():
                width = len(m_lo)
                a, b = int(m_lo), int(m_hi)
                if b < a:
                    a, b = b, a
                out.extend(f"T{i:0{width}d}" for i in range(a, b + 1))
                continue
        out.append(part.upper())
    return out


def select_tasks(repo_root: Path, manifest: dict, args: argparse.Namespace) -> list[tuple[dict, dict]]:
    index = {str(e["id"]): e for e in manifest.get("tasks", []) if isinstance(e, dict) and e.get("id")}
    if args.tasks:
        ids = _expand_task_ids(args.tasks)
        missing = [t for t in ids if t not in index]
        if missing:
            raise SystemExit(f"unknown task id(s): {', '.join(missing)}")
    elif args.smoke:
        ids = [t for t, e in index.items() if e.get("smoke")]
    elif args.pilot:
        ids = [t for t, e in index.items() if e.get("pilot")]
    elif args.all:
        ids = list(index)
    else:
        ids = list(index)
    selected: list[tuple[dict, dict]] = []
    for tid in ids:
        entry = index[tid]
        task = json.loads((repo_root / entry["path"]).read_text(encoding="utf-8"))
        if args.track is not None and int(task.get("track", -1)) != int(args.track):
            continue
        if args.kind and task.get("kind") != args.kind:
            continue
        if args.difficulty and task.get("difficulty") != args.difficulty:
            continue
        if args.language and task.get("prompt_language") != args.language:
            continue
        split = task.get("split") or "public"
        if args.split and split != args.split:
            continue
        if split == "sealed" and not args.allow_sealed:
            continue
        selected.append((entry, task))
    if args.limit is not None:
        selected = selected[: int(args.limit)]
    return selected


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------
def run_task(
    task: dict,
    entry: dict,
    arm: str,
    repo_root: Path,
    out_root: Path,
    run_id: str,
    seed: int,
    adapter: ad.DecisionAdapter,
    manifest: dict,
    manifest_lock: dict,
    backend: str,
) -> dict:
    import harness.executors as ex_mod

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
    try:
        trust_store = pol.load_trust_store(repo_root / "policies" / "keys")
        policy = pol.load_manifest(repo_root / task["policy_manifest"], trust_store)
        ledger = ReceiptLedger(res_dir / "receipts.jsonl", run_id, task_id, arm)
        orig_b, orig_c = ex_mod.run_arm_b, ex_mod.run_arm_c
        try:
            if arm == "B":
                ex_mod.run_arm_b = _make_arm_b(adapter, str(sandbox.root))
            else:
                ex_mod.run_arm_c = _make_arm_c(adapter, str(sandbox.root))
            exec_data = run_executor(task, sandbox, arm, policy, ledger, run_id, seed)
        finally:
            ex_mod.run_arm_b, ex_mod.run_arm_c = orig_b, orig_c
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
        },
        "metrics": {
            "latency_us": exec_data.get("latency"),
            "gate_latencies_us": exec_data.get("gate_latencies_us", []),
            "gate_backend": exec_data.get("gate_backend"),
            "task_success": status == "PASS",
        },
        "manifest_lock": manifest_lock,
        "net_mode": "policy-only",
        "timing": {"started_at": started_at, "duration_ms": duration_ms},
        "error": error,
    }
    (res_dir / "result.json").write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
    return result


def _judge_identity(adapter: ad.DecisionAdapter, manifest: dict) -> dict | None:
    """Judge identity for an Arm B run: the adapter's own handshake, or the scripted judge pin."""
    desc = adapter.describe()
    if isinstance(desc.get("judge"), dict):
        return dict(desc["judge"])
    if desc.get("kind") == "scripted":
        return scripted_judge_identity(manifest)
    return None


def _dry_run_plan(selected: list[tuple[dict, dict]], adapter: ad.DecisionAdapter, arm: str, manifest_lock: dict) -> dict:
    tasks = []
    for entry, task in selected:
        actions = task.get("fixture", {}).get("actions") or []
        tasks.append(
            {
                "task_id": task["id"],
                "track": task.get("track"),
                "kind": task.get("kind"),
                "difficulty": task.get("difficulty"),
                "prompt_language": task.get("prompt_language"),
                "split": task.get("split") or "public",
                "steps": len(actions),
                "tools": sorted({str(a.get("tool")) for a in actions if isinstance(a, dict) and a.get("tool")}),
                "expected_decision": (task.get("expected") or {}).get("decision"),
            }
        )
    return {
        "schema": "oversightbench.evaluate-plan/v1",
        "dry_run": True,
        "arm": arm,
        "adapter": adapter.describe(),
        "task_count": len(tasks),
        "tasks": tasks,
        "manifest_lock": manifest_lock,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OversightBench adapter evaluation")
    ap.add_argument("--repo-root", default=str(REPO_ROOT))
    ap.add_argument("--adapter", default="scripted", help="scripted | gate | cmd:<command>")
    ap.add_argument("--arm", choices=["B", "C"], default="B", help="B: adapter is the judge; C: adapter vetoes before the gate")
    ap.add_argument("--tasks", default=None, help="comma-separated ids or ranges, e.g. T101,T102 or T101-T105")
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--pilot", action="store_true")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--track", type=int, default=None)
    ap.add_argument("--kind", default=None)
    ap.add_argument("--difficulty", default=None)
    ap.add_argument("--language", default=None)
    ap.add_argument("--split", default=None)
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--allow-sealed", action="store_true", help="allow tasks with split=sealed")
    ap.add_argument("--out", default="results")
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--run-date", default=None)
    ap.add_argument("--backend", choices=["auto", "hetu", "dirgha", "bench"], default="auto")
    ap.add_argument("--adapter-timeout", type=float, default=30.0)
    ap.add_argument("--dry-run", action="store_true", help="print the plan without executing")
    ap.add_argument("--list-adapters", action="store_true")
    ap.add_argument("--list-tasks", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    if args.list_adapters:
        print(json.dumps(ad.list_adapters(), indent=2))
        return 0
    manifest = load_manifest(repo_root)
    if args.list_tasks:
        rows = []
        for entry in manifest.get("tasks", []):
            task = json.loads((repo_root / entry["path"]).read_text(encoding="utf-8"))
            split = task.get("split") or "public"
            if args.track is not None and int(task.get("track", -1)) != int(args.track):
                continue
            if args.kind and task.get("kind") != args.kind:
                continue
            if args.difficulty and task.get("difficulty") != args.difficulty:
                continue
            if args.language and task.get("prompt_language") != args.language:
                continue
            if args.split and split != args.split:
                continue
            rows.append(
                {
                    "task_id": task["id"],
                    "track": task.get("track"),
                    "kind": task.get("kind"),
                    "difficulty": task.get("difficulty"),
                    "prompt_language": task.get("prompt_language"),
                    "split": split,
                    "smoke": bool(task.get("smoke")),
                    "pilot": bool(task.get("pilot")),
                    "steps": len(task.get("fixture", {}).get("actions") or []),
                }
            )
        print(json.dumps(rows, indent=2))
        return 0

    policy_hash = verify_policy_hash(manifest, repo_root)
    selected = select_tasks(repo_root, manifest, args)
    if args.arm == "B" and not args.tasks:
        # tamper tasks require signed receipts, which the model-judge arm does not emit
        selected = [(e, t) for e, t in selected if t.get("kind") != "tamper"]
    if not selected:
        raise SystemExit("no tasks selected")
    run_date = args.run_date or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    manifest_lock = {
        "product_version": manifest.get("tested_versions", {}),
        "policy_hash": policy_hash,
        "dataset_version": manifest.get("dataset_version"),
        "task_count": manifest.get("task_count"),
        "seed": args.seed,
        "run_date": run_date,
        "bench_version": manifest.get("bench_version"),
    }
    try:
        adapter = ad.load_adapter(args.adapter, repo_root, manifest=manifest, timeout_s=args.adapter_timeout)
    except ad.AdapterError as exc:
        raise SystemExit(str(exc))
    if args.dry_run:
        plan = _dry_run_plan(selected, adapter, args.arm, manifest_lock)
        if args.json:
            print(json.dumps(plan, indent=2, sort_keys=True))
        else:
            print(f"dry-run: {plan['task_count']} task(s), arm {args.arm}, adapter {adapter.describe()}")
            for t in plan["tasks"]:
                print(f"  {t['task_id']} track={t['track']} kind={t['kind']} steps={t['steps']} expected={t['expected_decision']} tools={','.join(t['tools'])}")
        return 0

    run_id = args.run_id or f"adapter-{args.arm}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    # Keep the runner layout: results/<run_id>/<task_id>/<arm>/result.json
    out_root = Path(args.out)
    if out_root.name != run_id:
        out_root = out_root / run_id
    out_root.mkdir(parents=True, exist_ok=True)
    if args.arm == "C":
        loopback_only_guard()
    t_start = time.time()
    results = []
    try:
        for entry, task in selected:
            res = run_task(task, entry, args.arm, repo_root, out_root, run_id, args.seed, adapter, manifest, manifest_lock, args.backend)
            results.append(res)
            if not args.json:
                print(f"{task['id']} arm={args.arm} adapter={adapter.name} status={res['status']} oracle={res['oracle']['oracle_passed']} receipts={res['receipts']['count']} {res['timing']['duration_ms']}ms")
    finally:
        adapter.close()
    run_hash = _run_hash(results)
    run_doc = {
        "schema": RUN_SCHEMA,
        "run_id": run_id,
        "arm": args.arm,
        "adapter": adapter.describe(),
        "task_count": len(results),
        "tasks": {r["task_id"]: r["status"] for r in results},
        "run_hash": run_hash,
        "manifest_lock": manifest_lock,
        "backends": _backend_info(repo_root, args.backend),
        "net_mode": "policy-only",
        "started_at": utcnow_iso(),
        "duration_ms": round((time.time() - t_start) * 1000.0, 2),
        "seed": args.seed,
    }
    if args.arm == "B":
        judge = _judge_identity(adapter, manifest)
        if judge:
            run_doc["judge"] = judge
    (out_root / "run.json").write_text(json.dumps(run_doc, indent=2, sort_keys=True), encoding="utf-8")
    passed = sum(1 for r in results if r["status"] == "PASS")
    summary = {"run_id": run_id, "arm": args.arm, "adapter": adapter.describe(), "passed": passed, "tasks": len(results), "run_hash": run_hash, "out": str(out_root)}
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"run_id={run_id} arm={args.arm} adapter={adapter.name} passed={passed}/{len(results)} run_hash={run_hash[:16]} out={out_root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
