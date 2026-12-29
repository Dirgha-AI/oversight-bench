# Contributing

## Setup

```bash
python3 -m pip install --require-hashes -r requirements.lock
# native components (optional but required for the SLA rows and T52/T58)
bash native/lokahi-gate-cli/build.sh
bash native/arniko/build.sh
```

Python 3.11+ is required (CI uses 3.13). The native `lokahi-gate-bench` binary
is built from source into `native/lokahi-gate-cli/target/release/` and never
committed; `native/lokahi-gate-cli/bin/lokahi-gate-bench` is a wrapper that
runs it (and builds it on first use). The pinned Arniko build is likewise
built by CI and not committed.

## Tests and checks

```bash
python3 -m unittest discover -s tests -v
python3 harness/runner.py --validate
python3 harness/scaffold_validate.py .
python3 harness/dedup_lint.py .
python3 harness/naming_lint.py .
python3 harness/contamination.py
python3 v21/validate_v21.py
python3 v21/contamination_lint.py
python3 harness/leaderboard.py validate --all
python3 harness/repro.py capture --out run_manifest.json
python3 harness/repro.py verify --manifest run_manifest.json
python3 harness/runner.py --smoke --arm C --out results/smoke --run-id smoke
python3 harness/scorer.py --results results/smoke --gate smoke
```

The PR smoke workflow runs the same steps and enforces a 3-minute budget for
the 20-task smoke suite.

## Rules

- **Deterministic and offline.** No network, no GPU, no model calls in tasks,
  fixtures or tests. Mock servers bind `127.0.0.1` only.
- **No secrets, no real PII, no real company names, no private paths and no
  internal-only terms.** Fixtures are synthetic and defanged.
  `harness/naming_lint.py` enforces both the naming rule and the internal-term
  rule across the whole repository.
- **No competitor names** in repository files, changelog or docs.
- **No retracted figures** anywhere.
- **One writer per area.** Check open pull requests before editing shared
  files (`CHANGELOG.md`, `manifest.yaml`, `harness/runner.py`, `harness/scorer.py`).
- **Tests for every behaviour change.** Add or extend a test in `tests/`.
- **Changelog entry** under `## Unreleased` in `CHANGELOG.md` (Added / Changed
  / Fixed / Security).
- **Independent review** by a different model or agent before merge; merge with
  `--match-head-commit` once CI is green on the exact head.
- **Versioning** follows `VERSIONING.md`.

## Pull request checklist

- [ ] Tests pass locally and in CI on the exact head.
- [ ] `runner.py --validate`, `scaffold_validate.py`, `dedup_lint.py`,
      `naming_lint.py` and `contamination.py` pass.
- [ ] Smoke suite passes on Arm C (and pilot suite for task changes).
- [ ] Changelog entry added.
- [ ] No secrets, private paths, competitor names or retracted figures.
- [ ] Independent review recorded.
