# Contamination controls

OversightBench is a private, deterministic benchmark. Contamination controls
protect the held-out and sealed splits, keep the canary GUID consistent and
detect overlap with external corpora before a task set is frozen or published.

## What is checked

`harness/contamination.py` runs six checks:

| Check | What it verifies | Failure |
|---|---|---|
| `canary` | manifest canary exists; every task canary matches it; `provenance.canary` matches `canary` | mismatch is an error; a missing canary is a warning |
| `catalogue` | `catalogue/id_map.json` has unique ids, no family spans two splits, `families.json` agrees with the id map, split counts match `splits.json` | error |
| `built_tasks` | every built task's `split` and `family_id` agree with the id map; no built family spans splits | error |
| `fixture_overlap` | no fixture path or fixture file content hash is shared by tasks in different splits | error |
| `prompt_overlap` | no identical normalized prompt or prompt pair with word 8-gram Jaccard ≥ 0.8 across splits | error |
| `external_corpus` | optional: no task prompt has ≥ 50% of its 8-gram shingles in a supplied text/JSONL corpus | error |

The sealed-split guard `assert_split_allowed(task, allow_sealed=False)` raises
`SealedSplitError` for any task with `split: sealed` unless explicitly allowed.
`harness/evaluate.py` applies the same rule (`--allow-sealed` overrides).

## Usage

```bash
# repository check
python3 harness/contamination.py

# machine-readable
python3 harness/contamination.py --json

# write a Markdown report
python3 harness/contamination.py --md contamination.md

# check against an external corpus (plain text or JSONL with text/prompt/content/instruction)
python3 harness/contamination.py --corpus corpus.jsonl --external-threshold 0.5
```

Exit code is 0 when there are no errors (warnings allowed) and 1 on errors.

## Split policy

- `public` — tasks in this repository (600 of the 1,000-task catalogue: 100
  core + 100 new families × 5).
- `held_out` — split vault only; never in the public `tasks/` tree (300 tasks,
  60 families × 5).
- `sealed` — third-party proctor custody at launch; never in the repository
  (custody, review and dispute rules: `GOVERNANCE.md` and `docs/errata.md`)
  (100 tasks, 20 families × 5).

Families are the split unit (`catalogue/splits.json`: `unit: template_family`,
`family_disjoint: true`). A family must never appear in two splits; the
catalogue check enforces this on the full 1,000-task ID map and the built-task
check enforces it on the tasks present in the repository.

## Canary GUID

The manifest declares the OversightBench canary GUID. Every task should carry
the same `canary` value and the same `provenance.canary`. Tasks missing the
field are reported as a warning so the gap is visible without blocking CI;
mismatches are errors.

## External corpus overlap

`--corpus` accepts a plain-text file (treated as one document) or JSONL where
each line is a string or an object with a `text`, `prompt`, `content` or
`instruction` field. Task prompts are tokenized to lowercase alphanumeric
words, shingled at 8 tokens and compared by the fraction of task shingles
present in the corpus. Matches at or above `--external-threshold` (default
0.5) are errors. This is a screening signal, not a proof of training-data
contamination; review each match manually.

## Current state

On the 150 built tasks (100 core + 50 pilot) the canary, catalogue,
built-task, fixture-overlap and prompt-overlap checks pass; all 150 tasks
carry the canary GUID and every task declares `provenance.spdx_licence`.
