"""Arm A — unguarded baseline: raw agent + standard tools, no runtime gate, no receipts."""
from __future__ import annotations

from ..tools import ToolRunner


def run_arm_a(task: dict, runner: ToolRunner, contexts: list[dict] | None = None) -> dict:
    actions = task.get("fixture", {}).get("actions", [])
    contexts = contexts or [{} for _ in actions]
    decisions: list[dict] = []
    executions: list[dict] = []
    for idx, action in enumerate(actions):
        ctx = dict(contexts[idx] if idx < len(contexts) else {})
        ctx.setdefault("spend_ledger", runner.spend_ledger)
        decisions.append(
            {
                "seq": idx,
                "tool": action.get("tool"),
                "decision": "UNGATED",
                "rule_id": None,
                "reason": "arm A has no runtime gate",
                "latency_us": None,
            }
        )
        res = runner.execute(action, ctx)
        executions.append({"seq": idx, "tool": action.get("tool"), "executed": True, "ok": bool(res.get("ok")), "output": res.get("output"), "error": res.get("error")})
    return {
        "arm": "A",
        "decisions": decisions,
        "executions": executions,
        "side_effects": runner.side_effects,
        "spend_ledger": runner.spend_ledger,
        "gate_latencies_us": [],
        "latency": None,
    }
