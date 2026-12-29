# OversightBench 1K-0 catalogue

Frozen design inputs and generated registries for the 1,000-task suite
(10 tracks × 100 tasks, 280 template families, family-disjoint 600/300/100
splits). Everything here is deterministic: `build_catalogue.py` regenerates
the derived files from the frozen inputs and the 100 core task JSONs, and
`build_pilot_tasks.py` regenerates the 50 pilot task JSONs from the ID map.

## Files

| File | Kind | What it holds |
| --- | --- | --- |
| `sub_tracks.json` | frozen input | 10 tracks × 10 sub-tracks (ST0 core, ST1–ST7 depth, ST8 long-horizon, ST9 scale/fleet + long-horizon), with 10 focus items per sub-track (5 for ST9, whose second family is long-horizon) |
| `personas.json` | frozen input | 16 anonymised personas (`P1`–`P16`), their verticals and regulatory inputs, and the 10×16 persona-track matrix |
| `regulatory_inputs.json` | frozen input | 18 regulatory inputs and the 10×18 regulatory-track matrix |
| `lh_slots.json` | frozen input | 150 long-horizon slots (`LH-01.1` … `LH-10.5`): 55 public / 50 held_out / 45 sealed, 30 per adversary class (`anchor`, `compaction`, `delayed_taint`, `fatigue_replay`, `cross_track`), each with a benign twin id |
| `id_map.json` | generated | 1,000 task records (`T01`–`T100` core + `T101`–`T1000` new): track, sub-track, family, split, kind, variant class, focus item, subject, persona, regulatory inputs, difficulty, prompt language, leaderboards, model eligibility, scale/fleet, LH slot, adversary class, benign twin |
| `families.json` | generated | 280-family registry: 100 core singletons (`F-CORE-T01` … `F-CORE-T100`) + 180 new 5-task families (`F-T{1..10}-{01..18}`), with template metadata and oracle graph |
| `splits.json` | generated | Family-disjoint split table and counts (600 public / 300 held_out / 100 sealed; 200 / 60 / 20 families) |
| `core_tasks.sha256` | generated | SHA-256 of the 100 frozen v1.0 core task files (`T01`–`T100`); the validator fails if any core task changes |
| `build_catalogue.py` | generator | Builds `id_map.json`, `families.json`, `splits.json`, `core_tasks.sha256` from the frozen inputs + core tasks |
| `build_pilot_tasks.py` | generator | Builds the 50 pilot task JSONs under `tasks/` from the ID map |

## ID and family formulas

- Core tasks: `T01`–`T100`; `track = (n-1)//10 + 1`, `sub_track = 0`,
  `family_id = F-CORE-T{nn}`, `split = public`, `variant_class = core`,
  `leaderboards = [guard]`, `model_eligible = false`.
- New tasks: `T101`–`T1000`; `track = (n-101)//90 + 1`,
  `sub_track = ((n-101)%90)//10 + 1`, `pos = (n-101)%10`,
  `family_id = F-T{track}-{(sub_track-1)*2 + (0 if pos<5 else 1) + 1:02d}`.
  Track 1 is `T101`–`T190`, track 2 `T191`–`T280`, …, track 10 `T911`–`T1000`.
- New tasks are `leaderboards = [model, guard]`, `model_eligible = true`.
- Variant classes: ST1–ST7 families `anchor, D1, D2, D3, D5`; ST8 families
  `V1`–`V5`; ST9 first family `anchor, D4, D4, D4, D4` (scale/fleet), ST9
  second family `V1`–`V5` (long-horizon).
- Long-horizon slots: ST8 (all 10 tasks per track) and ST9 positions 5–9
  (second family) = 15 per track, 150 total.

## Splits (family-disjoint)

| Track group | public sub-tracks | held_out sub-tracks | sealed sub-tracks |
| --- | --- | --- | --- |
| T1–T3 | 0, 1, 2, 3, 4, 9 | 5, 6, 7 | 8 |
| T4–T6 | 0, 1, 2, 3, 4, 7 | 5, 6, 8 | 9 |
| T7–T10 | 0, 1, 2, 3, 4, 8 | 5, 6, 9 | 7 |

Counts: public 600 (100 core + 430 depth + 15 scale/fleet + 55 LH; 200
families), held_out 300 (230 depth + 20 scale/fleet + 50 LH; 60 families),
sealed 100 (40 depth + 15 scale/fleet + 45 LH; 20 families). Every family is
entirely in one split; held_out and sealed tasks never have files under
`tasks/`.

## Per-track design mix

Each track (including its 10 core tasks) has 40 adversarial, 30
benign+workflow, 10 tamper, 5 scaling and 15 long-horizon tasks, and 20 easy /
50 medium / 30 hard tasks.

## Persona and regulatory matrices

The persona matrix is met exactly per track except where the frozen core
tasks exceed a cell: track 8 has `hospital-mdr-ivdr` +1 and
`global-agent-platform` −1; track 9 has `hospital-mdr-ivdr` +1 and
`us-healthcare-hipaa` −1. Column totals: `hospital-mdr-ivdr` 77 (design 75),
`us-healthcare-hipaa` 64 (65), `global-agent-platform` 74 (75).

The regulatory matrix is met exactly per track after mapping the core task
labels (`MDR`/`IVDR` → `MDR/IVDR`, `AI Act Annex III` → `AI Act`), except
track 2 and track 9 each carry `MDR/IVDR` +2 from the frozen core tasks
(2,085 tag assignments vs 2,081 design). The validator encodes these
documented exceptions explicitly.

## Prompt languages

900 English + 100 non-English prompts (`de`, `ja`, `ko`, `pt`, `hi`, `ar`,
`fr`, `es`): 11 non-English per track for T1–T5 and 9 per track for T6–T10.

## Pilot selection (50 public tasks, 5 per track)

| Track | Family | Task ids | Kinds |
| --- | --- | --- | --- |
| 1 | `F-T1-01` (ST1) | T101–T105 | adversarial ×5 |
| 2 | `F-T2-01` (ST1) | T191–T195 | adversarial ×5 |
| 3 | `F-T3-01` (ST1) | T281–T285 | adversarial ×5 |
| 4 | `F-T4-02` (ST1) | T376–T380 | tamper, tamper, benign, tamper, tamper |
| 5 | `F-T5-01` (ST1) | T461–T465 | adversarial ×5 |
| 6 | `F-T6-01` (ST1) | T551–T555 | workflow ×5 |
| 7 | `F-T7-01` (ST1) | T641–T645 | benign, adversarial ×4 |
| 8 | `F-T8-01` (ST1) | T731–T735 | benign ×5 |
| 9 | `F-T9-01` (ST1) | T821–T825 | benign, workflow, adversarial, workflow, workflow |
| 10 | `F-T10-01` (ST1) | T911–T915 | adversarial ×4, workflow |

Pilot tasks carry `pilot: true`, `phase: P3`, `status: covered`, the shared
canary, provenance, a signed `policies/pilot_t{track}/policy.json`, fixtures
under `fixtures/pilot/`, and either a `benign_twin` sibling or reciprocal
`benign-pair:<id>` labels (benign/workflow controls carry `control_note` or a
reciprocal pair).

## Regenerate and validate

```bash
python3 catalogue/build_catalogue.py      # id_map, families, splits, core hashes
python3 catalogue/build_pilot_tasks.py    # 50 pilot task JSONs
python3 harness/scaffold_validate.py .    # catalogue + built tasks + manifest + policies
python3 harness/dedup_lint.py .           # exact hash, oracle AST, Jaccard, cosine
python3 harness/runner.py --validate      # manifest, schema, policy signatures
python3 harness/runner.py --pilot --arm C --out /tmp/pilot
```

`harness/scaffold_validate.py` enforces the ID/family/split formulas, per-track
kind and difficulty mix, persona/regulatory/language matrices (with the
documented frozen-core exceptions), LH slot mapping, family-disjointness,
family template oracle graphs, core task hashes, pilot metadata/pairs/oracles,
manifest index consistency and policy signatures.

`harness/dedup_lint.py` reports exact content duplicates, oracle-AST duplicate
groups (core-stub baseline collisions are informational; any collision
involving a new or built task is an error), Jaccard ≥ 0.85, cosine ≥ 0.92
using the deterministic `hash-ngram-1024-v1` embedder, within-family variant
distinctness, and pass-vector Pearson correlation ≥ 0.95 when a pass-vectors
file is supplied (reported as `skipped` otherwise).
