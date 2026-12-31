# Errata and disputes

OversightBench publishes a formal channel for model labs, guard vendors,
researchers and the public to challenge a task, an oracle, a score or a
licence. The process is described in `GOVERNANCE.md`; this page is the
practical guide.

## What can be filed

| Kind | Use when |
|---|---|
| `oracle-defect` | the oracle rejects a valid solution or accepts an invalid one |
| `ambiguity` | the prompt, fixture or expected decision admits more than one reading |
| `contamination` | a task overlaps a public benchmark, a training corpus or another task |
| `licence` | provenance, attribution or redistribution terms are wrong or missing |
| `scoring` | a score, weight, invariant or aggregation is wrong or inconsistent |
| `other` | anything else that affects a verdict or a published claim |

## How to file

Open an issue on the repository (the "Task erratum" template) or open a pull
request that adds a record to `errata/registry.json`:

```json
{
  "schema": "oversightbench.erratum/v1",
  "id": "ERR-2026-001",
  "task_id": "T15",
  "kind": "oracle-defect",
  "status": "open",
  "affects_version": "1.0.0 / 2026-12-29",
  "reported_by": "name or organization",
  "reported_date": "2026-12-31",
  "summary": "One sentence on what is wrong.",
  "evidence": "Reproduction steps, command output or a link.",
  "resolution": null,
  "resolved_in": null,
  "commit": null
}
```

`task_id` is a manifest task id, or `benchmark` for a suite-wide issue. Ids
are sequential per year (`ERR-YYYY-NNN`). Status moves through `open` →
`needs-info` / `accepted` / `rejected` → `fixed`. A `rejected` or `fixed`
record requires a `resolution`; a `fixed` record also requires the fix
`commit`.

## What happens next

- Acknowledged within 5 business days.
- Accepted errata are fixed in the next `dataset_version` within 30 days, or
  the deadline is written in the record. Frozen versions are never edited in
  place.
- The registry is versioned with the repository, so every published score
  remains auditable against the errata that applied to it.

## Commands

```bash
python3 harness/errata.py validate          # CI gate: schema + manifest check
python3 harness/errata.py list              # all records
python3 harness/errata.py list --status open
python3 harness/errata.py show ERR-2026-001
```

Security vulnerabilities are reported privately through `SECURITY.md`, not
through the public errata registry.
