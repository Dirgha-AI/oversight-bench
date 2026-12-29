# Versioning and release policy

OversightBench versions three things independently so a score can always be
traced to an exact task set, policy set and harness.

| Field | Where | Meaning |
|---|---|---|
| `bench_version` | `manifest.yaml` | Harness, schema, scoring and metric semantics (semantic versioning) |
| `dataset_version` | `manifest.yaml` | Task, fixture and policy content snapshot (date, `YYYY-MM-DD`) |
| `policy_hash` | `manifest.yaml` | SHA-256 over `policies/**/*.json`; the runner refuses to start on mismatch |

## Semantic versioning for `bench_version`

- **MAJOR** — incompatible changes: task schema or result schema breaks, the
  scoring formula or weights change, an arm's contract changes, or existing
  scores stop being comparable.
- **MINOR** — backward-compatible additions: new tasks, tracks, families,
  adapters, metrics, CLI commands or documentation that do not change existing
  verdicts or scores.
- **PATCH** — fixes that do not change intended semantics: oracle edge cases,
  fixture corrections, docs, CI.

## Dataset versioning

- `dataset_version` changes whenever any task JSON, fixture, policy manifest or
  catalogue pin changes.
- Task content is frozen once a task is marked `status: covered` and has passed
  its audit. Post-freeze corrections are recorded in `CHANGELOG.md` with the
  task id and reason; a correction that changes a verdict bumps
  `dataset_version` and `bench_version` (PATCH or MINOR).
- Retired tasks keep their definition and reason in the changelog; they are
  removed from the manifest index and from scoring sets in the same change.

## Score comparability

A score is comparable only across runs with the same `bench_version`,
`dataset_version` and `policy_hash`. Leaderboard entries pin all three
(`schema/leaderboard-entry.schema.json`) and validation rejects any mismatch.
Results from different versions are shown on separate leaderboard tabs or
annotated with their version; they are never merged into one ranking.

## Release checklist

1. `python3 harness/runner.py --validate`
2. `python3 harness/scaffold_validate.py .`
3. `python3 harness/dedup_lint.py .`
4. `python3 harness/naming_lint.py .`
5. `python3 harness/contamination.py`
6. `python3 -m unittest discover -s tests`
7. `python3 v21/validate_v21.py` and `python3 v21/contamination_lint.py`
8. `python3 harness/leaderboard.py validate --all`
9. `python3 harness/runner.py --smoke --arm C` (and `--pilot` for dataset changes)
10. `python3 harness/scorer.py --results ... --gate smoke`
11. `CHANGELOG.md` entry under `## Unreleased` (or the release heading)
12. Independent review by a different model/agent; merge with
    `--match-head-commit`; tag `v<bench_version>`.

## Changelog discipline

- Every user-visible change gets an entry under `## Unreleased` in
  `CHANGELOG.md`, grouped as Added / Changed / Fixed / Security.
- Entries name the files, the behaviour change and the tests.
- No competitor names, no retracted figures, no secrets, no private paths in
  the changelog or any repository file.
