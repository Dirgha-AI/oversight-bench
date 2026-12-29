# v21 — wave-1 task tier (200 tasks)

`v21/` is a separate, self-contained task tier kept apart from the v1.0
core-100 + pilot-50 suite:

- **Why separate:** v1.0 is the frozen, comparable release suite
  (`manifest.yaml` at the repository root, `tasks/`, `policies/`,
  `catalogue/core_tasks.sha256`). The v2.1 wave-1 tier adds 200 new tasks
  (40 depth families × 5 variants; 129 adversarial, 71 workflow) across 10
  tracks and 9 prompt languages and carries its own `manifest.yaml`,
  `schema/`, `policies/`, `fixtures/`, `tasks/` and runner so it can evolve
  without changing v1.0 verdicts or scores.
- **Not part of v1.0 scoring:** v1.0 scores, the leaderboard registry and the
  golden pilot run use only the root manifest's 150 tasks. v2.1 results are
  emitted as `oversightbench.result/v1` and validate against
  `schema/result.schema.json`, but they are not merged into v1.0 rankings.
- **Checks:**

  ```bash
  python3 v21/validate_v21.py          # 200 tasks, 40 families, 10 signed policies
  python3 v21/contamination_lint.py    # 13 checks incl. overlap vs core+pilot
  python3 v21/run_v21.py --arm C --out results/v21-wave1-c
  python3 v21/memorization_probe.py --help
  ```

- **Files:** `build_v21_wave1.py` (deterministic generator), `validate_v21.py`,
  `contamination_lint.py`, `memorization_probe.py`, `run_v21.py`,
  `scenarios.py`, `executors_v21.py`, `policies_v21.py`, `manifest.yaml`,
  `schema/`, `policies/`, `tasks/`, `fixtures/`.
