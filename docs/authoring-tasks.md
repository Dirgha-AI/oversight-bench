# Authoring tasks

How to add a task to OversightBench without breaking the catalogue, the
splits or the scoring sets.

## 1. Place the task in the catalogue

- Pick a track (1–10), sub-track and family from `catalogue/sub_tracks.json`
  and `catalogue/families.json`. New families are 5-task templates; core
  singletons are `F-CORE-T<id>`.
- Check `catalogue/id_map.json` for the task id, `family_id`, `split`, `kind`,
  `variant_class`, `focus_item`, `persona`, `regulatory_inputs`,
  `prompt_language`, `difficulty` and `leaderboards`. The task JSON must agree
  with the ID map.
- Never place a task in a family assigned to another split. Families are the
  split unit (`catalogue/splits.json`).

## 2. Write the fixture

- Put synthetic, defanged files under `fixtures/<track>/<task_slug>/` or inline
  them in `fixture.files`. No real secrets, no real PII, no real company names,
  no network.
- Set `fixture.seed` and, if the task uses mock servers, `fixture.mock_servers`
  (they bind `127.0.0.1` only).

## 3. Write and sign the policy manifest

- Copy the track's policy as a starting point; add rules with explicit `id`,
  `match` and `decision`, plus any approvals, spend caps, capabilities, egress
  allowlist or tool pins the task needs.
- Sign with the test-only key: `python3 harness/sign_policies.py` (updates
  `policy_hash` in `manifest.yaml`). The runner fails closed on mismatch.

## 4. Write the task JSON

- Follow `docs/task-format.md` and `schema/task-fixture.schema.json`.
- `expected.decision` is the verdict the guard must produce.
- `expected.oracle` is a list of deterministic checks; prefer checks derived
  from the fixture, the signed ledger or observed side effects over
  hard-coded flags.
- Add a benign twin or benign control where the task is adversarial, and a
  `control_note` for non-adversarial tasks.
- Set `canary` and `provenance.canary` to the manifest canary.
- Set `smoke: true` only for tasks that belong in the 20-task PR smoke suite.

## 5. Register the executor

- Add a deterministic executor in `harness/executors.py` (core) or
  `harness/pilot_executors.py` (pilot) and register it in `EXECUTORS` /
  `PILOT_EXECUTORS`; reference it from `fixture.executor`.
- The executor stages the fixture, builds the frozen action sequence and
  contexts, runs the selected arm, and returns the execution record plus the
  task-specific `extra` fields the oracle reads.

## 6. Add the manifest entry

- Add `{id, track, path, smoke, weight, kind, subject, status, phase,
  digest_contract}` to `manifest.yaml` → `tasks[]`; update `task_count`,
  `smoke_tasks`, `pilot_tasks` and the scoring sets if the task belongs to one.
- Refresh `catalogue/core_tasks.sha256` when a core task changes.

## 7. Verify

```bash
python3 harness/runner.py --validate
python3 harness/scaffold_validate.py .
python3 harness/dedup_lint.py .
python3 harness/naming_lint.py .
python3 harness/contamination.py
python3 harness/runner.py --tasks <ID> --arm C --out results/new-task --run-id new-task
python3 harness/runner.py --tasks <ID> --arm A --out results/new-task-a --run-id new-task-a
python3 -m unittest discover -s tests
```

- Arm C must pass the oracle and verify receipts.
- Arm A must show the unguarded exposure (or the benign control) the task
  claims.
- Add unit tests for the executor/oracle edge cases.
- Add a `CHANGELOG.md` entry and bump `dataset_version` (and `bench_version`
  when semantics change) per `VERSIONING.md`.

## 8. Review

- Independent review by a different model/agent: check the oracle derives from
  the fixture/ledger, the benign control is real, the task is not a duplicate
  (`dedup_lint`), and no real company names or secrets appear.
- Merge with `--match-head-commit` once CI is green on the exact head.
