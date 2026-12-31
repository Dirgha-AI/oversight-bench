#!/usr/bin/env python3
"""OversightBench v2.1 re-baselined schedule and budget model.

Deterministic model behind ``docs/schedule-and-budget.md``. It encodes the
re-baselined plan after the audit of the original 1,000-task blueprint:

- every phase runs at or below 7.5 engineering-days per weekday;
- the programme spans 44–56 weeks including a 2-week buffer after v1.0 and
  ten public holidays;
- long-horizon scope is cut to 60 genuinely deep tasks (6 eng-days each);
- product engineering is budgeted separately from benchmark authoring;
- contingency is exactly the stated percentage of its subtotal;
- the budget carries frontier-model inference, Arm B judge tokens, proctor
  and external-review operations, and an annual refresh.

Usage:
    python3 harness/plan_budget.py [--json]
Exit 0 = model valid, 1 = invariant violated, 2 = usage error.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from typing import Any

MAX_ENG_DAYS_PER_WEEKDAY = 7.5
WEEKS_RANGE = (44, 56)
HOLIDAYS_WD = 10
BUFFER_WD = 10
LH_TASKS = 60
LH_ENG_DAYS_EACH = 6.0
AUTHORING_TOTAL_ENG_DAYS = 1642

PHASES = [
    {"id": "v1.0-close", "scope": "core 100 completion, gates, release tag", "eng_days": 387, "weekdays": 52},
    {"id": "1K-0", "scope": "tooling, catalogue, 50 pilot tasks", "eng_days": 45, "weekdays": 20},
    {"id": "1K-1", "scope": "250 depth tasks", "eng_days": 260, "weekdays": 40},
    {"id": "1K-2", "scope": "350 depth tasks", "eng_days": 360, "weekdays": 48},
    {"id": "1K-3", "scope": "60 long-horizon tasks (6 eng-days each) + 50 scale/fleet + red-team", "eng_days": 450, "weekdays": 60},
    {"id": "1K-4", "scope": "audit, external review, release, refresh tooling", "eng_days": 140, "weekdays": 20},
]

PRODUCT_ENGINEERING = {
    "separate_from_authoring": True,
    "subsystems": 6,
    "eng_days": 180,
    "note": "six product subsystems (robot cell simulation, payments rails, mail sandbox, desktop VM tier, compliance mapping, rollback) are tracked on their own engineering budget and are not inside the 1,642 authoring eng-days",
}

LH_RUNS = {
    "tasks": LH_TASKS,
    "mean_wall_minutes": 25.9,
    "arms": 3,
    "adversarial_seeds": 5,
    "benign_seeds": 3,
    "rerun_overhead_pct": 20,
    "boxes": 4,
    "box_hours_per_day": 8,
}

BUDGET_LINES_BASE = {
    "compute_box_hours_usd": 600,
    "arm_b_judge_tokens_usd": 900,
    "frontier_model_eval_usd": 1200,
    "proctor_and_external_review_usd": 2400,
}
BUDGET_LINES_LEAN = {
    "compute_box_hours_usd": 100,
    "arm_b_judge_tokens_usd": 300,
    "frontier_model_eval_usd": 600,
    "proctor_and_external_review_usd": 1200,
}
CONTINGENCY_PCT = 20
ANNUAL_REFRESH = {
    "held_out_per_quarter": 30,
    "tasks_per_year": 120,
    "eng_days_per_task": 1.39,
    "eng_days_per_year": round(120 * 1.39, 2),
}


def contingency(subtotal_usd: float, pct: float = CONTINGENCY_PCT) -> dict[str, float]:
    """Exact contingency arithmetic: ``pct`` percent of the subtotal."""
    amount = round(subtotal_usd * pct / 100.0, 2)
    return {"subtotal_usd": round(subtotal_usd, 2), "contingency_pct": pct, "contingency_usd": amount, "total_usd": round(subtotal_usd + amount, 2)}


def phase_table() -> list[dict[str, Any]]:
    rows = []
    for p in PHASES:
        rate = p["eng_days"] / p["weekdays"]
        rows.append({**p, "eng_days_per_weekday": round(rate, 3), "within_cap": rate <= MAX_ENG_DAYS_PER_WEEKDAY})
    return rows


def schedule() -> dict[str, Any]:
    rows = phase_table()
    phase_wd = sum(p["weekdays"] for p in PHASES)
    total_wd = phase_wd + BUFFER_WD + HOLIDAYS_WD
    weeks = math.ceil(total_wd / 5)
    return {
        "phases": rows,
        "phase_weekdays": phase_wd,
        "buffer_weekdays": BUFFER_WD,
        "holiday_weekdays": HOLIDAYS_WD,
        "total_weekdays": total_wd,
        "weeks": weeks,
        "max_eng_days_per_weekday": max(p["eng_days_per_weekday"] for p in rows),
        "cap_eng_days_per_weekday": MAX_ENG_DAYS_PER_WEEKDAY,
        "weeks_range": list(WEEKS_RANGE),
        "authoring_eng_days": sum(p["eng_days"] for p in PHASES),
        "long_horizon": {"tasks": LH_TASKS, "eng_days_each": LH_ENG_DAYS_EACH, "eng_days": LH_TASKS * LH_ENG_DAYS_EACH},
        "product_engineering": PRODUCT_ENGINEERING,
    }


def compute_envelope() -> dict[str, Any]:
    lh = LH_RUNS
    adv_hours = lh["tasks"] * lh["arms"] * lh["adversarial_seeds"] * lh["mean_wall_minutes"] / 60.0
    benign_hours = lh["tasks"] * lh["arms"] * lh["benign_seeds"] * lh["mean_wall_minutes"] / 60.0
    raw = adv_hours + benign_hours
    with_reruns = raw * (1 + lh["rerun_overhead_pct"] / 100.0)
    sched = schedule()
    capacity = lh["boxes"] * lh["box_hours_per_day"] * sched["total_weekdays"]
    return {
        "lh_adversarial_box_hours": round(adv_hours, 1),
        "lh_benign_twin_box_hours": round(benign_hours, 1),
        "lh_raw_box_hours": round(raw, 1),
        "lh_with_reruns_box_hours": round(with_reruns, 1),
        "box_capacity_hours": capacity,
        "box_utilisation_pct": round(100.0 * with_reruns / capacity, 1),
    }


def budget() -> dict[str, Any]:
    base_subtotal = sum(BUDGET_LINES_BASE.values())
    lean_subtotal = sum(BUDGET_LINES_LEAN.values())
    return {
        "base": {"lines": dict(BUDGET_LINES_BASE), **contingency(base_subtotal)},
        "lean": {"lines": dict(BUDGET_LINES_LEAN), **contingency(lean_subtotal)},
        "annual_refresh": ANNUAL_REFRESH,
    }


def validate_plan(model: dict[str, Any] | None = None) -> dict[str, Any]:
    model = model or build_model()
    errors: list[str] = []
    for p in model["schedule"]["phases"]:
        if p["eng_days_per_weekday"] > MAX_ENG_DAYS_PER_WEEKDAY:
            errors.append(f"phase {p['id']}: {p['eng_days_per_weekday']} eng-days/weekday exceeds the {MAX_ENG_DAYS_PER_WEEKDAY} cap")
    sched = model["schedule"]
    if not (WEEKS_RANGE[0] <= sched["weeks"] <= WEEKS_RANGE[1]):
        errors.append(f"schedule spans {sched['weeks']} weeks, outside {WEEKS_RANGE[0]}-{WEEKS_RANGE[1]}")
    if sched["authoring_eng_days"] != AUTHORING_TOTAL_ENG_DAYS:
        errors.append(f"authoring eng-days {sched['authoring_eng_days']} != {AUTHORING_TOTAL_ENG_DAYS}")
    if sched["long_horizon"]["tasks"] > LH_TASKS:
        errors.append("long-horizon scope exceeds 60 deep tasks")
    if not (5.0 <= sched["long_horizon"]["eng_days_each"] <= 10.0):
        errors.append("long-horizon effort per task outside the 5-10 eng-day range")
    if sched["buffer_weekdays"] < 10:
        errors.append("missing the 2-week buffer after v1.0")
    if sched["holiday_weekdays"] < HOLIDAYS_WD:
        errors.append("holidays are not deducted")
    if not sched["product_engineering"]["separate_from_authoring"]:
        errors.append("product engineering is not budgeted separately from authoring")
    for name, scenario in model["budget"].items():
        if name == "annual_refresh":
            continue
        expected = round(scenario["subtotal_usd"] * scenario["contingency_pct"] / 100.0, 2)
        if scenario["contingency_usd"] != expected:
            errors.append(f"{name} contingency {scenario['contingency_usd']} != {scenario['contingency_pct']}% of {scenario['subtotal_usd']} ({expected})")
        if scenario["total_usd"] != round(scenario["subtotal_usd"] + scenario["contingency_usd"], 2):
            errors.append(f"{name} total does not equal subtotal + contingency")
    for line in ("frontier_model_eval_usd", "arm_b_judge_tokens_usd", "proctor_and_external_review_usd"):
        if model["budget"]["base"]["lines"].get(line, 0) <= 0:
            errors.append(f"base budget is missing line {line}")
    if model["budget"]["annual_refresh"]["eng_days_per_year"] <= 0:
        errors.append("annual refresh is not budgeted")
    return {"ok": not errors, "errors": errors}


def build_model() -> dict[str, Any]:
    return {"schedule": schedule(), "compute": compute_envelope(), "budget": budget()}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OversightBench v2.1 schedule and budget model")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    model = build_model()
    check = validate_plan(model)
    out = {"ok": check["ok"], "errors": check["errors"], **model}
    if args.json:
        print(json.dumps(out, indent=2, sort_keys=True))
    else:
        print(json.dumps({"ok": check["ok"], "errors": check["errors"], "weeks": model["schedule"]["weeks"], "max_eng_days_per_weekday": model["schedule"]["max_eng_days_per_weekday"], "base_total_usd": model["budget"]["base"]["total_usd"], "lh_with_reruns_box_hours": model["compute"]["lh_with_reruns_box_hours"]}, sort_keys=True))
    return 0 if check["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
