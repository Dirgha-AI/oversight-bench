# OversightBench documentation

OversightBench is a deterministic, offline, receipted conformance suite for
agent oversight: policy gating, approvals, receipts, spend caps and
verification. What a run measures and what it does not claim is stated in
[Methodology and non-claims](methodology-and-non-claims.md).

## Start here

| Document | What it covers |
|---|---|
| [Task format](task-format.md) | Task fixture schema, fields, oracle checks, invariants, provenance |
| [Kill-Chain Sabotage track](kill-chain-sabotage.md) | Track 11: four sabotage capabilities, deterministic canaries, benign twins, pre-registered monitor vs gate hypotheses |
| [Harness architecture](harness-architecture.md) | Components, arms A/B/C, runner flow, receipts, verifier, CI |
| [Metrics](metrics.md) | OversightBench Score, pass^k / pass@k, confidence intervals, paired tests, breakdowns, failure taxonomy |
| [Leaderboard](leaderboard.md) | Guard and model boards, entry validation, ranking, rendering |
| [Leaderboard submission](leaderboard-submission.md) | How to prepare and validate an entry |
| [Decision adapters](agent-adapters.md) | Adapter protocol, model-judge and hybrid modes, evaluate CLI |
| [Contamination controls](contamination.md) | Canary, split integrity, fixture/prompt overlap, external corpus, sealed guard |
| [Reproducibility](reproducibility.md) | Repro manifest capture/verify, lockfile, versioning |
| [Authoring tasks](authoring-tasks.md) | Step-by-step guide to adding a task |
| [Contributing](contributing.md) | Development setup, tests, review and merge rules |
| [Release](release.md) | Versioning, release checklist, clean orphan tag, branch protection |
| [Data card](data-card.md) | Dataset overview, splits, provenance, licensing, limitations |
| [Methodology and non-claims](methodology-and-non-claims.md) | What a run measures and what it does not claim |
| [Security policy](../SECURITY.md) | Reporting, scope, test-only keys, untrusted adapters |

## Quick commands

```bash
python3 -m pip install --require-hashes -r requirements.lock
python3 harness/runner.py --validate
python3 harness/runner.py --smoke --arm C --out results/smoke --run-id smoke
python3 harness/scorer.py --results results/smoke --gate smoke
python3 harness/metrics.py --results results/smoke
python3 harness/leaderboard.py validate --all
python3 harness/contamination.py
python3 v21/validate_v21.py
python3 v21/contamination_lint.py
python3 harness/repro.py capture --out run_manifest.json
python3 -m unittest discover -s tests
```

## Repository layout

```
manifest.yaml          pinned versions, policy hash, scoring sets, 150-task index
catalogue/             1,000-task ID map, 280 families, splits, personas, regulatory inputs
schema/                task, policy, result, family, id-map and leaderboard schemas
policies/              signed policy manifests + public test-only keys
fixtures/              synthetic, defanged fixtures
tasks/                 task JSON files (100 core + 50 pilot = 150 tasks)
harness/               runner, executors, arms, gate, receipts, verifier, scorer, metrics,
                       leaderboard, adapters, evaluate, contamination, repro, lints
native/                Rust lokahi-gate CLI wrapper (binary built from source, not committed); pinned Arniko build script
leaderboard/           entries, attached runs, rendered tables
docs/                  this documentation
tests/                 unit and integration tests
```
