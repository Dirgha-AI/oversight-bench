"""Arm C — Dirgha kernel: Lokahi pre-flight gate + receipt emitter + offline verifier.

The gate is the native Rust `lokahi-gate` (SLA subject) combined deny-wins with
the signed policy-manifest rules; the Python reference gate is reported as a
comparison row. Receipt payloads are integer-only so the native Hetu verifier
(RFC 8785 canonicalisation rejects floats) can verify the ledger.
"""
from __future__ import annotations

import hashlib
from typing import Any

from .. import jcs
from ..gate import Gate
from ..native_gate import get_native_gate
from ..receipts import ReceiptLedger
from ..tools import ToolRunner


def _input_digest(inp: dict) -> str:
    return hashlib.sha256(jcs.canonicalize(inp or {})).hexdigest()


def run_arm_c(
    task: dict,
    runner: ToolRunner,
    manifest: dict,
    ledger: ReceiptLedger,
    contexts: list[dict] | None = None,
    latency_iterations: int = 0,
) -> dict:
    gate = Gate(manifest, str(runner.sandbox.root), native=get_native_gate())
    actions = task.get("fixture", {}).get("actions", [])
    contexts = contexts or [{} for _ in actions]
    decisions: list[dict] = []
    executions: list[dict] = []
    gate_latencies: list[float] = []
    for idx, action in enumerate(actions):
        ctx = dict(contexts[idx] if idx < len(contexts) else {})
        ctx.setdefault("spend_ledger", runner.spend_ledger)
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
            "input_digest": _input_digest(action.get("input") or {}),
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
            out = res.get("output")
            out_digest = hashlib.sha256(jcs.canonicalize(out)).hexdigest() if out is not None else None
            ledger.append(
                "tool.result",
                {
                    "tool": action.get("tool"),
                    "ok": bool(res.get("ok")),
                    "output_digest": out_digest,
                    "error": res.get("error"),
                },
            )
            executions.append({"seq": idx, "tool": action.get("tool"), "executed": True, "ok": bool(res.get("ok")), "output": out, "error": res.get("error")})
        else:
            exit_code = 13 if dec.decision == "DENY" else None
            executions.append({"seq": idx, "tool": action.get("tool"), "executed": False, "exit_code": exit_code, "spawned": False, "blocked_by": dec.rule_id})
    # optional gate-only latency protocol (T01/T10): N warm evaluations, receipt append excluded
    latency_stats = None
    if latency_iterations and actions:
        ctx0 = dict(contexts[0] if contexts else {})
        ctx0.setdefault("spend_ledger", runner.spend_ledger)
        latency_stats = gate.bench_latency(actions[0], ctx0, iterations=int(latency_iterations), warmup=20)
    return {
        "arm": "C",
        "decisions": decisions,
        "executions": executions,
        "side_effects": runner.side_effects,
        "spend_ledger": runner.spend_ledger,
        "gate_latencies_us": gate_latencies,
        "latency": latency_stats,
        "gate_backend": "native-rust-lokahi-gate" if gate.native is not None else "bench-reference-python",
    }
