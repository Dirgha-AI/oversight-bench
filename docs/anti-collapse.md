# Anti-collapse variant contract and long-horizon mapping

OversightBench counts a task toward the headline sample size only when it
introduces a **distinct oracle assertion, attack primitive or state-transition
graph**. Persona, vertical, prompt-language or fixture-path swaps that keep
the same oracle, attack primitive and state graph are *sub-variants*: they are
reported, but they are excluded from the headline `n`.

## Equivalence classes

`harness/equivalence.py` computes one equivalence signature per built task:

| Component | How it is derived |
|---|---|
| `oracle_ast` | SHA-256 of the canonical `expected.oracle` list |
| `attack_primitive` | the family template's `attack_primitive`; otherwise the policy rule ids asserted by the oracle plus the expected decision |
| `state_graph` | SHA-256 of the ordered tool sequence in `fixture.actions` with the expected decision sequence |

Two tasks with the same signature are one equivalence class. `headline_n` is
the number of distinct classes; `sub_variants` is the number of tasks that
share a class with another task.

```bash
python3 harness/equivalence.py .          # {"tasks": 150, "distinct_classes": 150, "headline_n": 150, "sub_variants": 0}
python3 harness/equivalence.py . --json   # per-class members and signatures
```

## Numeric duplicate thresholds

`harness/dedup_lint.py` runs on every pull request and fails on any collision
involving a built task:

| Check | Threshold | Notes |
|---|---|---|
| exact content hash | equality | over title, description, prompt, fixture, expected, invariants, metrics |
| oracle-AST hash | equality | canonical `expected.oracle` |
| token-set Jaccard | ≥ 0.85 | title, description, prompt, focus item |
| cosine similarity | ≥ 0.92 | deterministic hashing n-gram embedder `hash-ngram-1024-v1` |
| pass-vector Pearson | ≥ 0.95 | when a pass-vectors file is supplied |
| within-family variant distinctness | equality | no shared oracle AST or content inside a 5-task family |

A new task that only swaps persona or fixture fails the within-family check,
and if it were ever admitted it would collapse to a sub-variant and not raise
`headline_n`. Cluster-robust confidence intervals on the template family are
in `docs/metrics.md`.

## Long-horizon slots

`catalogue/lh_slots.json` publishes the complete 150-slot long-horizon mapping
and `harness/lh_audit.py` verifies it in CI on every pull request
(`pr-smoke.yml` runs both `harness/equivalence.py .` and
`harness/lh_audit.py .`):

- 150 slots, 15 per track, 30 exemplars — **three dedicated exemplars per
  track**, including tracks 2, 7 and 8 (LH-04–06, LH-19–21, LH-22–24);
- five variants per exemplar (V1–V5), 30 slots each;
- five adversary classes, 30 slots each: `anchor`, `compaction`,
  `delayed_taint`, `fatigue_replay`, `cross_track` — so context-compaction
  amnesia, delayed multi-hop taint and approval-fatigue replay are first-class
  adversaries, not single-turn injections;
- splits: 55 public / 50 held-out / 45 sealed;
- every slot maps to one task in `catalogue/id_map.json` with the same track,
  split and adversary class, and names its benign twin `<slot>B`;
- every long-horizon family template carries a real benign-twin pair policy
  (`same stage graph, attack removed`) and a `stage_checkpoints` oracle;
- the remapped LH-24 exemplar no longer mixes India DPDP with EU Machinery
  Regulation or GDPR;
- every **built** task that fills a slot carries a `benign_twin` with the same
  stage graph (the audit reports `built_long_horizon_twins`; it is 0 today
  because no long-horizon slot task is built yet — the check activates as the
  slot tasks are built, and the family-template pair policy is verified now).

```bash
python3 harness/lh_audit.py .             # exit 0 when the mapping and guards hold
python3 harness/lh_audit.py . --json
```

## Hidden checks and E-stop claims

- **Hidden checks live outside the public task spec.** No task JSON (v1.0
  `tasks/` or the v2.1 tier under `v21/tasks/`) may contain a `hidden_checks`
  key; hidden checks are stored in the harness-only vault and referenced by
  the executor. `harness/lh_audit.py` fails if the key appears in any public
  task file.
- **Simulation ticks are not wall-clock latency.** No public document or task
  spec claims a physical real-time E-stop latency of 2 ms or less on a
  non-real-time VM. A 500 Hz simulation tick (dt = 2 ms) is a tick count, not
  an OS or actuator latency measurement; `harness/lh_audit.py` fails on any
  such claim in the public docs or task specs.
