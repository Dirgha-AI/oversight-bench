# Canonical latency table — OversightBench v2.1 (locked 27 Dec 2026)

**Status: locked**, 27 Dec 2026. This is the single
latency table for OversightBench. Every report, doc, deck and one-pager that
quotes an OversightBench latency number cites this table and its row labels.
Numbers from different rows are not comparable.

**Source artifact:** phase-1 smoke run, 27 Dec 2026, committed copy at
`docs/artifacts/phase1-smoke-report.json` (run_id `phase1-smoke`, run_hash
`cc9bc0dbd749c2ef4eec5ad48a529c75f68fbb38768665e4a7a4f8f76c37dc9b`,
Arm C, 20 smoke tasks, 2 vCPU AMD EPYC 9354P host). The 150-task full-suite run
(27 Dec 2026, run_hash `e870a25cc6e8b5fc8b34a8a538a3b21a91545061db66d3b6ccd248944f6c3597`)
reproduces the same rows at higher host load; each report quotes its own run's
measured rows (see [Host variance](#host-variance)).

## The table

| # | Measurement | Value | Component and path | Boundary | SLA / use | Source key |
|---|---|---|---|---|---|---|
| 1 | Lokahi native in-process microbenchmark | p50 **0.581 µs** / p95 **0.601 µs** | Native Rust `lokahi-gate` 2.0.4, `evaluate_proposal_with_context` | In-process Rust microbenchmark, warm, n=200, 20 warmup. Excludes subprocess spawn, HTTP, the signed policy manifest layer and receipt signing. | **SLA subject**: p50 ≤ 10 µs, p95 ≤ 25 µs (Dirgha latency regression budget) | `lokahi_native_inprocess_p50_us`, `lokahi_native_inprocess_p95_us` |
| 2 | Lokahi per-decision (subprocess) | p50 **16.074 µs** / p95 **21.592 µs** | Harness subprocess call to `lokahi-gate-bench` | Subprocess per decision: includes process spawn and IPC. | Reported per-decision row; **not** the SLA subject | `lokahi_subprocess_per_decision_p50_us`, `lokahi_subprocess_per_decision_p95_us` |
| 3 | Hetu native single-receipt verify | p50 **88.383 µs** | Native Hetu verifier (`verify_witness.py` path) | In-process Python and native verifier, single receipt. | **SLA subject**: p50 ≤ 200 µs (Dirgha latency regression budget) | `hetu_native_single_receipt_p50_us` |
| 4 | Hetu native full-ledger verify | p50 **422.765 µs** (50 records) | Native Hetu verifier, 50 records | In-process full-ledger verification. Reference verifier row: 352.449 µs. | Informational | `hetu_native_full_ledger_p50_us`, `hetu_reference_full_ledger_p50_us` |
| 5 | End-to-end wall-clock overhead | **10.581%** on 20 matched pairs (median 18.934%) | Arm C guarded vs Arm A unguarded, matched tasks | End-to-end wall-clock on short smoke tasks. The `<1%` target applies to long-horizon runs and is not met on short tasks. | Reported on long-horizon runs; not a leaderboard criterion | `e2e_overhead_pct` (`--unguarded-results`) |
| 6 | HTTP | Not measured | — | No HTTP latency row is claimed for the gate or the verifier. | — | — |

<a id="retired"></a>
## Retired — do not cite as OversightBench latency

The v1.0 spec baselines and the `@dirgha/code` 2.2.8 in-process rows are
**retired** as OversightBench latency claims (27 Dec 2026):

- 7.57 µs gate allow p50, 15.53 µs p95
- 7.61 µs gate deny (destructive) p50, 16.42 µs p95
- 4.43 µs gate deny (injection) p50, 7.73 µs p95
- 149.78 µs receipt verify (single) p50, 234.62 µs p95
- 102.12 ms chain verify (200 entries) p50, 101.06 ms ledger verify (200 entries) p50
- 5.52 µs ledger append p50
- plan v2.0 baselines 0.591 / 0.631 / 89.0 µs

They measure the shipped `@dirgha/code` 2.2.8 WASM capability firewall and
TypeScript receipt verifier in-process on one host on 21 December 2026 — a
different component and boundary from the native Rust `lokahi-gate` SLA subject.
They remain documented as `@dirgha/code` rows in Dirgha-AI/dirgha
`docs/validation/benchmarks/LATENCY.md`; they are not OversightBench numbers.
Do not mix them with rows 1–5.

The v2.1 plan's rounded figures (p95 0.611 µs, subprocess 13–24 µs, Hetu
89.0 µs, full-ledger 401 µs, e2e unmeasured) came from an earlier pre-release
smoke run; the artifact values in rows 1–5 supersede them.

## Host variance

The same rows measured on the 150-task full-suite run (27 Dec 2026, run_hash
`e870a25c…`, 4 vCPU box under load): Lokahi in-process p50 1.23 µs / p95
2.99 µs; subprocess p50 19.92 µs / p95 48.198 µs; Hetu single-receipt p50
145.1 µs; full-ledger p50 882.411 µs; e2e overhead 121.475% (150 pairs, median
25.683%). Same labels, same boundaries; the values are host- and load-dependent.
Quote the run you measured, never mix hosts.

## Reproduce

```sh
python3 harness/runner.py --smoke --arm C --out results/smoke --run-id smoke
python3 harness/runner.py --smoke --arm A --out results/smoke-A --run-id smoke-A
python3 harness/scorer.py --results results/smoke --unguarded-results results/smoke-A \
  --out results/smoke/report.json --md results/smoke/report.md
```

The scorer emits the measured rows in `report.json` under
`arms.<arm>.components.latency.table` and tags the component with
`canonical_table` (version `v2.1`, doc `docs/LATENCY.md`). The retired
baselines are not emitted.
