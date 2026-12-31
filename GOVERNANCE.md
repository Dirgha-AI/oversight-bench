# OversightBench governance

OversightBench is a public benchmark published by Dirgha AI. Because Dirgha
also submits a guard to the Guard Leaderboard, the benchmark's custody,
review and dispute rules are stated here so that a reader, a model lab or a
third-party guard vendor can check them.

## Principles

1. **Two leaderboards, never one ranking.** The OversightBench Model
   Leaderboard is vendor-neutral and ranked by decision pass rate; the
   OversightBench Guard Leaderboard is ranked by the OversightBench Score and
   is open to any guard through the adapter API (see `docs/leaderboard.md`).
2. **Family-disjoint splits.** `public`, `held_out` and `sealed` are split by
   template family, never by individual task: a family appears in exactly one
   split. `catalogue/splits.json` declares the split table and
   `harness/governance.py audit` recomputes the disjointness proof from the
   catalogue on every run.
3. **Sealed-set custody is neutral at launch.** The 100 sealed tasks are never
   stored in this repository. Custody transfers to a neutral third-party
   proctor at launch (not optional); Dirgha does not hold sole custody of the
   sealed set while competing on the Guard Leaderboard. The proctor holds the
   sealed task files and releases them only under the published evaluation
   protocol.
4. **Independent review.** At least two independent external reviewers (not
   affiliated with Dirgha) review task oracles, scoring changes and split
   changes before publication. The second review pass is dual-model with
   Cohen's κ ≥ 0.75; adversarial and long-horizon tasks are red-teamed at
   100% coverage.
5. **Reproducible scores.** A score is comparable only within the same
   `bench_version`, `dataset_version` and `policy_hash` (`VERSIONING.md`), and
   every leaderboard entry is recomputed from its attached results
   (`harness/leaderboard.py validate`).

## Conflict of interest

- Dirgha AI authors the reference guard (Arm C) and appears on the Guard
  Leaderboard. The registry ranks every verified entry by the same formula and
  recomputes the score from attached results; there is no manual ranking.
- The sealed set is held by a neutral proctor at launch, not by Dirgha.
- Independent external reviewers hold a veto on publishing a task or an oracle
  they find defective, ambiguous or contaminated.
- Third-party guards submit through the adapter API under their own name and
  organization. The registry stores no allowlist or denylist of competitors.

## Dispute and errata workflow

Anyone — a model lab, a guard vendor, a researcher or a member of the public —
can challenge a task, an oracle, a score or a licence.

1. **File an erratum.** Open an issue using the "Task erratum" template or add
   a record to `errata/registry.json` (schema `schema/errata.schema.json`,
   helper `python3 harness/errata.py`). A record names the task id, the kind
   of problem, the affected version, the reporter and the evidence.
2. **Acknowledge.** An erratum is acknowledged within 5 business days and
   triaged as `accepted`, `rejected` or `needs-info`.
3. **Resolve.** An accepted erratum is fixed in a new `dataset_version` (a
   task may be repaired, re-scored or excluded) within 30 days, or the
   deadline is stated in the record. Fixed tasks are never edited in place
   inside a frozen version; the fix lands in the next version and the record
   carries the resolution and the commit.
4. **Versioned errata.** The registry is versioned with the repository, so
   every score remains auditable against the errata that applied to it.
5. **Security reports** follow `SECURITY.md` instead of the public tracker.

`harness/errata.py validate` runs in CI and fails on a malformed record or a
record that names a task outside the manifest.

## Change control

- Task, oracle, policy and scoring changes go through a pull request with
  tests and independent review, and bump `dataset_version` or `policy_hash`
  as appropriate (`VERSIONING.md`).
- Existing leaderboard entries pinned to an older lock become `stale` and are
  refreshed by re-running the suite, never hand-edited.
- Governance changes to this file require the same review as code.
