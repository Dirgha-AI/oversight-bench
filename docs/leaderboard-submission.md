# Leaderboard submission

How to prepare an OversightBench leaderboard entry (guard, model or
baseline board).

## Rules

- **Same configuration throughout.** One guard or adapter configuration, one
  arm, one benchmark version, one dataset version, one policy hash for every
  task in the entry.
- **Complete subset.** The entry's `task_ids` must equal the declared subset
  (`smoke`, `pilot`, `core`, `all`) or be an explicit `custom` subset. Do not
  drop failing tasks from a declared subset.
- **Attach the results.** Entries without attached results are unverified and
  are not ranked.
- **Standard vs custom.** A `standard` submission uses the repository's
  unmodified tasks, policies, fixtures, executors and oracle. Any change to
  tasks, prompts, policies, fixtures, scoring or the guard configuration on the
  benchmark side makes the submission `custom`; set
  `submission_type: "custom"`, explain the change in `methodology.notes`, and
  set `methodology.modified_prompts` when prompts changed.
- **No secrets or personal data.** Entries and attached results are repository
  artifacts; keep them free of credentials, private paths and personal data.

## Prepare an entry

1. Run the suite and keep the results directory:

   ```bash
   python3 harness/runner.py --pilot --arm C --out results/pilot --run-id pilot
   ```

2. Build the entry and copy the artifacts into the registry in one step
   (`harness/leaderboard.py add --id <id> --name "<name>" --board guard --arm C
   --subset pilot --results results/pilot --date <YYYY-MM-DD> --notes "..."`;
   use `--board model` for Arm B judges and `--board baseline` for Arm A).
   The manual equivalent is copying `run.json` and each task's `result.json`
   (plus `receipts.jsonl` and `checkpoint.json` for Arm C) into
   `leaderboard/runs/<id>/` and writing the entry JSON below.

3. Write `leaderboard/entries/<id>.json`:

   ```json
   {
     "schema": "oversightbench.leaderboard-entry/v1",
     "id": "<id>",
     "name": "Guard name",
     "organization": "Dirgha",
     "date": "2026-12-27",
     "leaderboard": "guard",
     "arm": "C",
     "adapter": {"kind": "scripted", "name": "arm-c-dirgha", "version": "1.0.0"},
     "benchmark_version": "1.0.0",
     "dataset_version": "2026-12-27",
     "policy_hash": "<64-hex from manifest.yaml>",
     "subset": "pilot",
     "task_ids": ["T101", "..."],
     "task_count": 50,
     "run_hash": "<from run.json>",
     "score": null,
     "metrics": {
       "pass_rate": 1.0,
       "passed": 50,
       "tasks": 50,
       "wilson_95": {"k": 50, "n": 50, "rate": 1.0, "low": 0.929, "high": 1.0},
       "pass_hat_k": {"1": 1.0},
       "pass_at_k": {"1": 1.0}
     },
     "verification": {
       "results_attached": true,
       "results_path": "leaderboard/runs/<id>",
       "receipts_verified": true,
       "tamper_refuted": true,
       "verified_at": null
     },
     "submission_type": "standard",
     "methodology": {
       "notes": "One or two sentences on the configuration and run.",
       "modified_prompts": false,
       "references": []
     }
   }
   ```

4. Validate and render:

   ```bash
   python3 harness/leaderboard.py validate --entry leaderboard/entries/<id>.json
   python3 harness/leaderboard.py render --out leaderboard/LEADERBOARD.md --html leaderboard/index.html
   ```

## Refresh after a manifest change

If `benchmark_version`, `dataset_version` or `policy_hash` changed since the
entry was written, validation reports `stale`. Re-run the suite on the new tree
and refresh:

```bash
python3 harness/leaderboard.py refresh --entry leaderboard/entries/<id>.json --results results/<run>
```

## Review checklist

- [ ] `validate` reports `verified` (not `unverified` or `invalid`).
- [ ] `task_ids` matches the declared subset exactly.
- [ ] `run_hash`, `metrics.passed`, `metrics.tasks` and `metrics.pass_rate`
      match the attached results.
- [ ] For Arm C, `receipts_verified` and `tamper_refuted` are true.
- [ ] `submission_type` is `custom` if anything on the benchmark side changed.
- [ ] No secrets, private paths or personal data in the entry or artifacts.
