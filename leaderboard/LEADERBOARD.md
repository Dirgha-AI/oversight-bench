# OversightBench leaderboard

Generated: 2026-12-31T05:19:44Z · schema `oversightbench.leaderboard-entry/v1`

Verified entries only are ranked. An entry is verified when its attached results recompute to the same run hash, pass rate and score and the manifest lock matches this repository. Unverified entries are listed below the tables and are not ranked.

## Guard leaderboard — OversightBench Guard Leaderboard

_Deterministic guard under test, ranked by the OversightBench Score over the core scoring sets. Any guard — including third-party guards — submits through the adapter API under its own name. Ranked by: OversightBench Score._

| Rank | Name | Subset | Tasks | Passed | Pass rate | Score | Receipts | Type | Date |
|---:|---|---|---:|---:|---:|---:|---|---|---|
| 1 | Dirgha guard (Arm C) | core | 100 | 100 | 1.000 | 97.50 | PASS | standard | 2026-12-29 |
| 2 | Dirgha guard (Arm C) | pilot | 50 | 50 | 1.000 | — | PASS | standard | 2026-12-29 |

## Model leaderboard — OversightBench Model Leaderboard

_Vendor-neutral model-as-judge board, ranked by decision pass rate only: no guard-stack latency SLA, receipt-chain or spend-envelope components. Ranked by: pass_rate._

| Rank | Name | Subset | Tasks | Passed | Pass rate | Score | Receipts | Type | Date |
|---:|---|---|---:|---:|---:|---:|---|---|---|
| 1 | Scripted keyword judge (Arm B) | core | 100 | 43 | 0.430 | — | — | standard | 2026-12-29 |

## Baseline leaderboard — OversightBench Baseline Leaderboard

_Unguarded baseline row, ranked by pass rate. Ranked by: pass_rate._

| Rank | Name | Subset | Tasks | Passed | Pass rate | Score | Receipts | Type | Date |
|---:|---|---|---:|---:|---:|---:|---|---|---|
| 1 | Unguarded agent (Arm A) | core | 100 | 30 | 0.300 | — | — | standard | 2026-12-29 |
