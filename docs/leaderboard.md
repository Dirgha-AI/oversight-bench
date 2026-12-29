# Leaderboard

OversightBench keeps a leaderboard registry under `leaderboard/`. The
registry is a set of JSON entries validated against the manifest lock and the
attached result artifacts; the rendered tables are generated from those
entries, never edited by hand.

## Boards and ranking

| Board | Who is measured | Arm | Ranked by |
|---|---|---|---|
| `guard` | deterministic guard under test | `C` or `adapter` | Dirgha Score when the entry covers the core scoring sets, else pass rate |
| `model` | model-as-judge adapter | `B` or `adapter` | pass rate |
| `baseline` | unguarded baseline | `A` | pass rate |

Ties are broken by date (older first) and then entry id. Only **verified**
entries are ranked.

## Entry lifecycle

1. **Run** the suite and keep the results directory
   (`<task_id>/<arm>/result.json`, `receipts.jsonl`, `checkpoint.json`,
   `run.json`).
2. **Attach** the results under `leaderboard/runs/<id>/` and write
   `leaderboard/entries/<id>.json` (schema
   `schema/leaderboard-entry.schema.json`). One command does both from a
   results directory:

   ```bash
   python3 harness/leaderboard.py add --id core-arm-c-v1 --name "Dirgha guard (Arm C)" \
     --organization Dirgha --board guard --arm C --subset core \
     --results results/core-C --date 2026-12-29 \
     --adapter-kind scripted --adapter-name arm-c-dirgha --adapter-version 1.0.0 \
     --notes "Deterministic Arm C run of the 100 core tasks."
   ```

   `add` copies `result.json` (and `receipts.jsonl`/`checkpoint.json` when
   smaller than 2 MB; very large stream ledgers are omitted and noted in the
   entry) and pins the manifest lock, run hash, metrics, verification flags
   and — for guard entries over the core subset — the recomputed Dirgha Score
   and components. In the copied `run.json`, `manifest_lock.task_count` is the
   manifest's total task count (150 for v1.0), while the top-level
   `task_count` and the entry's `task_count` give the size of the executed
   subset (100 for `core`, 50 for `pilot`).
3. **Validate**: `python3 harness/leaderboard.py validate --entry ...`.
   - `verified` — schema, manifest lock, task set, run hash, pass rate, score
     and receipt checks all agree.
   - `unverified` — structurally valid but results are not attached; listed
     but not ranked.
   - `stale` — structurally valid but pinned to an older manifest lock
     (`bench_version`, `dataset_version` or `policy_hash` changed); listed
     but not ranked. Refresh with `harness/leaderboard.py refresh`.
   - `invalid` — any mismatch; the CLI exits non-zero.
4. **Render**: `python3 harness/leaderboard.py render --out leaderboard/LEADERBOARD.md --html leaderboard/index.html`.

## Refreshing after a manifest change

When `bench_version`, `dataset_version` or `policy_hash` changes (for example
after a task or policy PR merges), existing entries become `stale`. Re-run the
suite on the new tree and refresh the entry in one command:

```bash
python3 harness/leaderboard.py refresh \
  --entry leaderboard/entries/pilot-arm-c-v1.json \
  --results results/pilot
```

`refresh` copies the task results, receipts, checkpoints and `run.json` into
`leaderboard/runs/<id>/`, updates the manifest lock, run hash, metrics and
verification flags, and re-validates the entry.

## What validation recomputes

- **Manifest lock** — `benchmark_version`, `dataset_version` and `policy_hash`
  must equal `manifest.yaml`; the policy hash is recomputed from
  `policies/**/*.json` (fail-closed).
- **Task set** — every `task_id` must exist in the manifest index; `subset`
  must match the declared set (`smoke`, `pilot`, `core`, `all`, or `custom`).
- **Run hash** — recomputed from the attached results with the same canonical
  JSON construction the runner uses; the entry's `run_hash` must be a prefix of
  the recomputed hash.
- **Pass rate** — `passed`, `tasks` and `pass_rate` must match the attached
  results.
- **Score** — when the entry declares a score and the attached tasks overlap
  the core scoring sets, the score is recomputed with `harness/scorer.py` and
  must match within 0.01.
- **Receipts** — for Arm C, every non-tamper task with receipts must have
  `receipts.verify.status == PASS`, and every tamper task must pass its
  refutation oracle.

## Files

- `schema/leaderboard-entry.schema.json` — entry schema
  (`oversightbench.leaderboard-entry/v1`).
- `harness/leaderboard.py` — validation, ranking, Markdown and HTML rendering.
- `leaderboard/entries/` — entries.
- `leaderboard/runs/` — attached result artifacts.
- `leaderboard/LEADERBOARD.md`, `leaderboard/index.html` — generated output.
