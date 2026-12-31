---
name: Task erratum
about: Challenge a task, an oracle, a score or a licence (see docs/errata.md)
title: "ERR-YYYY-NNN: <task id> — <one-line summary>"
labels: erratum
---

## Erratum

- **Task id** (or `benchmark`):
- **Kind** (`oracle-defect` / `ambiguity` / `contamination` / `licence` / `scoring` / `other`):
- **Affects version** (`bench_version` / `dataset_version` / `policy_hash`):
- **Reported by**:

## What is wrong

One or two sentences.

## Evidence

Reproduction steps, command output, or a link.

## Expected resolution

What should change — the task, the oracle, the score, the documentation or nothing (if the report is rejected).

---

Maintainers: record the outcome in `errata/registry.json` (`python3 harness/errata.py validate`).
