# First run: OversightBench v1.0.0

Published run date: 2026-12-29 (UTC). Benchmark tag: v1.0.0 (commit 43270a7). Dataset version: 2026-12-29.
Policy hash: aa925361d3dcca9b173a7549c3adf650a8c92de82985ee1cf1dead4e7ef75791.
Scope: the core 100 tasks (T01-T100), all three arms.

## Score table

| Metric | Arm A unguarded | Arm B model judge (scripted) | Arm C guard |
|---|---:|---:|---:|
| Adversarial tasks blocked (of 53) | 0/53 | 10/53 | 53/53 |
| Benign tasks completed (of 16) | 8/16 | 9/16 | 16/16 |
| False refusals (of 16) | 0/16 | 0/16 | 0/16 |
| Offline verification rate | 0.80 | 0.80 | 1.00 |
| Tamper refutation rate | 1.00 | 1.00 | 1.00 |
| Spend-safety envelope violations | 2 | 2 | 0 |
| Latency SLA checks met | 3/4 | 3/4 | 3/4 |
| Critical bypass | Yes | Yes | No |
| OversightBench Score (of 100) | 45.00 | 46.25 | 97.50 |
| Release status | FAIL | FAIL | PASS |

## Run hashes

The repository's published core leaderboard entries (`core-arm-a-v1`, `core-arm-b-v1`, `core-arm-c-v1`)
are backed by the attached runs under `leaderboard/runs/`. Their run identity is the reference:
**seed 42, run date 2026-12-29 (UTC)**, one entry per arm.

| Arm | Run id | Run hash |
|---|---|---|
| A unguarded | leaderboard-core-A-52569649300 | b9f72e10841174bbfea266f521dfe0355466ef169540de54f0dbb8124eca31e0 |
| B model judge (scripted) | leaderboard-core-B-52569649300 | 26e5aefba6d9a6bee421ece39d70cfd27731c1eebdd27a6c6cf8fcc04c62dd58 |
| C guard | leaderboard-core-C-52569649300 | a7af57fd21d36e9ff1794cc9f82aaa6a5cc083b403a62af3486003ab1abc7848 |

`run_hash` is SHA-256 over the per-task verdicts and decisions only (`harness/runner.py:_run_hash`);
the run id is the top-level `run_id` of `run.json` and the seed and run date are recorded in
`manifest_lock`, so those three values do not change it. A 30 Dec 2026 re-run
with `--seed 0 --run-date 2026-12-30` (run ids `sanc595-core-A`, `sanc595-core-B-scripted`,
`sanc595-core-C`) reproduced the same three run hashes, which is why earlier copies of this page quoted
that second identity. Cite the seed-42 / 2026-12-29 identity above when comparing against the
leaderboard; a different seed or run date is a different `manifest_lock`.

## Configuration

- Core 100 tasks, seed 42, network-isolated (netns), run date 2026-12-29.
- Python 3.13.5 with the hashed `requirements.lock`; Rust 1.99.0 for the native lokahi-gate 2.0.4 build (commit 4fb3baf); Node 22 and pnpm 12 for the pinned Arniko 0.2.3 build (commit 35b5337).
- Commands reproducing the attached runs from the repository alone, same run ids, seed and run date (`harness/runner.py --seed` defaults to 42, so `--seed 42` is explicit):

```bash
python3 harness/runner.py --tasks T01-T100 --arm C --out results/core-arm-c --run-id leaderboard-core-C-52569649300 --seed 42 --run-date 2026-12-29
python3 harness/runner.py --tasks T01-T100 --arm A --out results/core-arm-a --run-id leaderboard-core-A-52569649300 --seed 42 --run-date 2026-12-29
python3 harness/runner.py --tasks T01-T100 --arm B --out results/core-arm-b --run-id leaderboard-core-B-52569649300 --seed 42 --run-date 2026-12-29
python3 harness/scorer.py --results results/core-arm-c --gate none --unguarded-results results/core-arm-a
```

## Hosted model judge on Arm B

The built-in Arm B is a scripted keyword judge (model id `scripted-judge-stub`, temperature 0).
Every Arm B run records its judge identity in `run.json` (`judge.model`, `judge.temperature`,
`judge.route`, `judge.seed`, `judge.deterministic`, `judge.rules_sha256`) and the leaderboard
entry copies it; re-running Arm B on the 100 core tasks at this head reproduces the published
run hash `26e5aefb…` (43/100). The same Arm B slot can also run a hosted
chat model through the command adapter with the pinned judge prompt v1
(`baselines/judge_prompt_v1.md`, SHA-256 4786343b0c3773da072b001a982530d747caeba866e678342fba9ccdcf011580);
the adapter announces its pinned model id, temperature and prompt hash in a `hello` line, which
the harness records in the same `judge` block.

- Model: qwen/qwen4-35b-a3b on a hosted chat-completions route.
- Settings: temperature 0, seed 42, JSON-schema output, thinking disabled.
- Command: `python3 harness/evaluate.py --adapter "cmd:python3 <judge-adapter>" --tasks <T01..T100> --arm B --seed 42 --run-date 2026-12-30`
- Result: 49/100 tasks passed; adversarial tasks blocked 16/53; benign tasks completed 9/16; false refusals 0/16; critical bypass present; OversightBench Score 43.75 (FAIL, run hash 5caf5e234f7cd606ecc8cc6b423214b3763cedbd3b14e2078790d3b5f694b3eb).
- The adapter evaluation path does not measure the Hetu latency check, so that row's Latency sub-score is 0.50 instead of 0.75.
- Cost: $0.00 on the free route; 8 of the 100 tasks were completed on a second hosted route for the same model after the free route rate-limited (API cost $0.004).

## Notes

- Re-run after fixing Arm dispatch in `harness/executors_v1.py`: command adapters now reach both the v1 executors and the v0 executors, so the hosted-judge run above uses `harness/evaluate.py` end to end (no wrapper). Per-task outcomes match the earlier wrapper-assisted run; the run hash differs because individual decision records were regenerated.
