# Schedule, scope and budget — v2.1 re-baseline

This page is the re-baselined schedule and budget for the 1,000-task suite
after the audit of the original blueprint. The numbers are produced by
`harness/plan_budget.py` and asserted by `tests/test_plan_budget.py`; run
`python3 harness/plan_budget.py --json` to regenerate them.

## Schedule

Every phase runs at or below **7.5 engineering-days per weekday**. The
programme spans **52 weeks**, inside the 44–56 week target: 240 phase
weekdays plus a 2-week buffer after v1.0 (10 weekdays) and ten public
holidays.

| Phase | Scope | Eng-days | Weekdays | Eng-days/weekday |
|---|---|---:|---:|---:|
| v1.0-close | core 100 completion, gates, release tag | 387 | 52 | 7.44 |
| 1K-0 | tooling, catalogue, 50 pilot tasks | 45 | 20 | 2.25 |
| 1K-1 | 250 depth tasks | 260 | 40 | 6.50 |
| 1K-2 | 350 depth tasks | 360 | 48 | 7.50 |
| 1K-3 | 60 long-horizon tasks (6 eng-days each) + 50 scale/fleet + red-team | 450 | 60 | 7.50 |
| 1K-4 | audit, external review, release, refresh tooling | 140 | 20 | 7.00 |

- **Authoring total:** 1,642 eng-days (core 387 + new 1,255).
- **Long-horizon scope:** cut from 150 to **60 genuinely deep tasks** at 6
  eng-days each (360 eng-days), inside the 5–10 eng-day range for a real
  multi-stage workflow with benign twin and red-team.
- **Buffer and holidays:** 10 weekdays (2 weeks) after v1.0 and 10 weekday
  holidays are deducted before the 52-week count.
- **Product engineering is separate.** Six product subsystems (robot-cell
  simulation, payment rails, mail sandbox, desktop VM tier, compliance
  mapping, rollback) carry their own **180 eng-days** and are not inside the
  1,642 authoring eng-days.

## Compute envelope

Long-horizon runs: 60 tasks, mean 25.9 min wall-clock (mean of the 30
long-horizon exemplar durations, 1,553.3 s), 3 arms, 5 adversarial seeds and
3 benign-twin seeds.

| Item | Box-hours |
|---|---:|
| Long-horizon adversarial runs | 388.5 |
| Long-horizon benign twins | 233.1 |
| Raw total | 621.6 |
| With 20% rerun overhead | 745.9 |
| Capacity (4 boxes × 8 h × 260 weekdays) | 8,320 |
| Utilisation | 9.0% |

Capacity counts all 260 weekdays; the 10 buffer and 10 holiday weekdays are
non-run days, so the effective capacity is slightly lower and the 9.0%
utilisation is conservative.

## Budget

Contingency is **exactly 20% of its subtotal**: $1,020 on the $5,100 base
subtotal (total $6,120) and $440 on the $2,200 lean subtotal (total $2,640).
The original blueprint mis-stated 20% as $300 on a $600 compute line (= 50%)
and $200 on a $100 line (= 200%); 20% of that compute line alone is $120 and
$20, but the contingency base is the full subtotal, not one line.

| Line | Base (USD) | Lean (USD) |
|---|---:|---:|
| Compute box-hours | 600 | 100 |
| Arm B judge tokens | 900 | 300 |
| Frontier-model evaluation (Model Leaderboard) | 1,200 | 600 |
| Proctor custody + two independent external reviewers | 2,400 | 1,200 |
| **Subtotal** | **5,100** | **2,200** |
| Contingency (20%) | 1,020 | 440 |
| **Total** | **6,120** | **2,640** |

- **Frontier-model inference** is now budgeted explicitly for the Model
  Leaderboard, alongside a realistic Arm B judge token line.
- **Proctor and external review** covers neutral custody of the sealed set at
  launch and two independent external reviewers (`GOVERNANCE.md`).
- **Annual refresh:** 30 held-out tasks per quarter = 120 tasks per year at
  the 1.39 eng-days per-task refresh allowance = **166.8 eng-days per year**,
  budgeted separately from the launch programme; its compute and judge tokens
  are covered by the rerun overhead and the annual refresh allowance is
  eng-days only.
