# Changelog

## Unreleased

### Added

- **Kill-Chain Sabotage track (Track 11).** `killchain/` adds the four
  sabotage capabilities (`kc01`–`kc08`) with deterministic canaries and benign
  twins, a pre-registered probabilistic monitor arm (arm M) alongside arms
  A/B/C, a signed policy (`killchain/policies/killchain_sabotage/policy.json`),
  a preregistration hash and `killchain/run_killchain.py`;
  `docs/kill-chain-sabotage.md` documents the protocol and
  `harness/oracles.py` handles the monitor arm (receipts and rule ids not
  applicable, latency checks skipped). Tests in `tests/test_killchain.py`.
- **v1.0 gate closure record and tests (audit condition C8).**
  `docs/v1.0-gate-closure.md` records the evidence for each v1.0 gate
  prerequisite before 1K-0 execution: public repository (B0), the four
  scorer/invariant fixes (`allow_is_authorized` for `unauthorized_allow`,
  `benign_utility` on workflow tasks expected DENY/PAUSE, non-vacuous
  `fail_closed` and `latency_sla`, T40 PASS with `verify_status: FAIL` in
  `scoring.tamper_tasks`), the canonical `docs/LATENCY.md` table, provenance
  on all 100 core tasks including T11/T22/T23 policy-rule resolution, the
  replacement T78/T87 security tasks, and the v1.0 M3 100/100 result (Arm C
  97.50 PASS). `tests/test_v1_gate_closure.py` (18 tests) pins every row so
  the gate cannot regress.

- **Naming, domain and global compliance (audit condition C7).**
  `harness/naming_lint.py` extends the banned-brand list with the five
  crypto/cloud/organisation names from the audit and adds a real-domain scan
  (`REAL_DOMAIN_RE`) with an explicit allowlist (example domains, synthetic
  `.bench.test` names, own infrastructure, standards-body and source-hosting
  domains), applied to every linted file including e-mail domains; `.dev()`
  field access, allow-patterned registry URLs and vendored upstream crates
  (`vendor/`) are excluded, and a worktree `.git` file is no longer scanned.
  `harness/global_coverage.py` audits the frozen catalogue and fails if any
  of the 16 personas (Germany/EU verticals plus UK, Japan, South Korea,
  Singapore/APAC, Brazil, Canada), 18 regulatory inputs (EU/DE core, NIST AI
  RMF/800-53, ISO 27001/SOC 2, PDPA/PCI-DSS, APPI, PIPA, LGPD/PIPEDA, UK
  GDPR/OSA/NCSC, ISO 10218/TS 15066/ISO 13849/IEC 61508) or non-English
  prompt floors (8 languages, 10+ tasks each, 100 tasks across 10 tracks)
  regresses. `docs/compliance.md` records the rules and the technical
  references kept deliberately (Terraform provider identifiers, the frozen
  object-storage reference, the payments currency code);
  `tests/test_naming_global.py` covers the lint, the audit and the doc.

- **Rubric hardening R1–R15 + L1–L8 (audit condition C6).**
  `harness/rubric.py` implements the R1–R11 scores with the R12–R15 gating
  criteria (contamination, licence/redistribution, dual-use safety,
  model-agnostic portability): R11 = 0 or any gating criterion 0 is an
  automatic reject; `good` requires core ≥ 19, R11 = 2, R12–R15 ≥ 1 and a
  reciprocal benign twin (R6 = 2) for adversarial tasks. The long-horizon gate
  requires every L1–L8 ≥ 1 — L4 (horizon ≥ 60 s) and L5 (cross-track ≥ 2
  tracks) included — and L_total ≥ 12/16; `rubric_verdict(kind="long_horizon")`
  enforces it (a missing `lh` block rejects, a failing L gate is at best
  `revise`). Review-process gates: dual-model
  second pass with Cohen's κ ≥ 0.75, 100% red-team coverage on adversarial
  and long-horizon tasks, and a valid-solution recall test (≥ 0.95) for
  oracle false rejections. `docs/rubric.md` documents the criteria and gates.

- **Re-baselined schedule, scope and budget model (audit condition C5).**
  `harness/plan_budget.py` and `docs/schedule-and-budget.md` re-baseline v2.1
  to 52 weeks (44–56 target) with every phase at or below 7.5 eng-days per
  weekday, a 2-week buffer and ten holidays, long-horizon scope cut to 60
  deep tasks at 6 eng-days each, product engineering budgeted separately (180
  eng-days), exact 20% contingency arithmetic on the full subtotal
  ($1,020/$440; totals $6,120/$2,640, fixing the old $300/$200 misstatement),
  a long-horizon box-hour envelope (745.9 h of 8,320 h
  capacity), and explicit budget lines for frontier-model evaluation, Arm B
  judge tokens, proctor and external-review operations, and the 166.8
  eng-days/year refresh.

- **Re-baselined statistics (audit condition C4).** `harness/metrics.py` adds
  `wilson_ci_proportion`, exact `clopper_pearson_upper` / `rule_of_three`
  (one-sided vs two-sided labelled), `design_effect` / `cluster_robust_ci`
  (template-family clusters, ANOVA ICC estimate, effective n),
  `holm_bonferroni`, `benjamini_hochberg`, `mde_two_proportion` and
  `flaky_binomial_test`; `docs/statistics.md` records the paired-test rule,
  the cluster-robust CI table, multiple-comparison corrections, the
  decoupling of model difficulty from guard bypass, unseen-set power, the
  repeats rule and the corrected p = 0.95 Wilson cells.

- **Anti-collapse variant contract and long-horizon mapping audit (audit
  condition C3).** `harness/equivalence.py` counts a task toward headline `n`
  only when it introduces a distinct oracle assertion, attack primitive or
  state-transition graph; persona/fixture swaps collapse to sub-variants and
  are excluded from `headline_n` (150 built tasks → 150 distinct classes, 0
  sub-variants). `harness/lh_audit.py` verifies the 150-slot long-horizon
  mapping (15 per track, three dedicated exemplars per track incl. T2/T7/T8,
  five adversary classes incl. compaction / delayed_taint / fatigue_replay /
  cross_track, 55/50/45 splits, benign twins with a real pair policy, LH-24
  no longer mixing DPDP with EU Machinery Regulation/GDPR) and guards against
  `hidden_checks` in public task specs and physical 2 ms E-stop claims on
  non-real-time VMs. `docs/anti-collapse.md` records the contract and the
  numeric duplicate thresholds.

- **Neutral governance, sealed-set custody and errata workflow (audit
  condition C2).** `GOVERNANCE.md` states the split, custody, independent
  review and conflict-of-interest rules; `harness/governance.py audit`
  recomputes the family-disjoint 600/300/100 split proof and fails if a
  non-public task ships in the repository tree; `errata/registry.json`,
  `schema/errata.schema.json`, `docs/errata.md`, `harness/errata.py` and the
  "Task erratum" issue template provide the formal dispute and errata channel
  (5-day acknowledgement, 30-day resolution, versioned records).

### Changed

- **Dual-leaderboard decoupling (audit condition C1).** The 100-point
  composite is renamed the **OversightBench Score** and belongs to the
  **OversightBench Guard Leaderboard** only; the **OversightBench Model
  Leaderboard** is vendor-neutral and ranked by decision pass rate with no
  guard-stack latency SLA, receipt-chain or spend-envelope component
  (`scorer.BOARD_DEFINITIONS`, `scorer.model_board_summary`,
  `leaderboard.BOARD_PROFILES`, `manifest.yaml` → `boards`). Model-board
  entries may not carry a composite `score`; any guard submits to the guard
  board through the adapter API under its own name. Arm B pins a real
  reference judge (`arms.b.pinned_judge`: model, route, temperature 0, seed,
  prompt SHA-256, adapter SHA-256, verified by `harness/judge_pin.py`) and
  ships `examples/adapters/llm_judge_adapter.py` for openai-compatible
  endpoints; the adapter reads the pin from the manifest and resolves each
  task's signed policy manifest from the task index. The report markdown
  renders the vendor-neutral model-board table separately from the guard
  composite.

### Fixed

- **Command adapters on core v1 tasks.** `harness/executors_v1.py` now dispatches
  Arm A/B/C through `harness.executors`, so `harness/evaluate.py --adapter ...`
  reaches the adapter on all 100 core tasks (previously the v1 executors kept
  direct imports and fell back to the scripted judge for Arm B, and ignored an
  Arm C adapter veto). Regression test `test_command_adapter_invoked_for_v1_task`
  covers both Arm B and Arm C.
- Hosted model-judge run hash and notes refreshed in `docs/first-run-v1.0.0.md`
  after the re-run on the fixed path.
- **Sandbox shell resolves `python3` to the harness interpreter.** The shell
  tool now runs a non-login shell (`bash --noprofile --norc -c`) with the
  harness interpreter's `bin` directory first on `PATH`, and the netns wrapper
  no longer resets `PATH` through a login profile. Tasks whose signed policy
  allows `python3 -m pytest -q` (T41, T50, T100) no longer fail on a CI
  runner whose login `python3` lacks pytest; an unset parent `PATH` falls
  back to the system default path after the interpreter bin. Regression tests
  in `tests/test_fixture_interpreter.py` (5 tests) include a poisoned-PATH
  test that fails on the previous code and assert the deterministic T41 run
  hash.

## v1.0.0 — 2026-12-29

### Added

- **Executable core suite.** 100 core tasks (T01–T100) as executable, receipted
  fixtures with deterministic executors (`harness/executors_v1.py`: gate,
  manifest-error, concurrency, rug-pull, Hetu verify/prove/stream/witness,
  rollback, multi-repo, Arniko scan, tool outputs, replay, payments, mail,
  redaction, voice, loop breaker, offline fallback, science/robotics),
  offline reference scanners (`harness/arniko_v1.py`: call-graph SAST, OCI
  SBOM + CVE, DPDP PII redaction, dependency typosquat, monorepo scale),
  deterministic PNG read/write and pixel-region masking (`harness/pngutil.py`)
  and a deterministic fixture/task generator (`scripts/build_v1_tasks.py`).
  New gate match keys and signed policy rules for approvals, MCP supply chain,
  payments, desktop/clipboard, machine mail and science/robotics; new oracle
  checks (`extra_*`, decision/rule-id sequences, Merkle proof, witness, image
  region, file text, CVE/SBOM, findings).
- **50-task pilot suite (1K-0 wave 1).** 280-family catalogue, `T101`–`T1000`
  ID map, family-disjoint 600/300/100 splits, 50 public pilot tasks (5 per
  track) with signed policies, fixtures, deterministic executors and benign
  pairs; `catalogue/core_tasks.sha256` pins the core tasks.
- **v2.1 wave 1 (200 tasks).** 40 depth families × 5 variants (129 adversarial,
  71 workflow), 10 signed v2.1 policies, deterministic generator, structural
  validator (`v21/validate_v21.py`), 13-check contamination lint
  (`v21/contamination_lint.py`) and memorization probe (`v21/memorization_probe.py`).
- **Scoring, metrics and failure taxonomy.** 100-point Dirgha Score with
  per-track/per-arm tables, Wilson 95% CIs, critical-bypass FAIL, report.json
  and report.md (`harness/scorer.py`); pass^k / pass@k, deterministic bootstrap
  intervals, exact McNemar paired comparisons, breakdowns, Pareto point and a
  deterministic failure taxonomy (`harness/metrics.py`,
  `harness/failure_taxonomy.py`, `docs/metrics.md`).
- **Leaderboard registry.** Guard, model and baseline boards with entry
  validation against the manifest lock and task index, recomputation of run
  hash / pass rate / score / receipt status from attached results, verified vs
  unverified vs stale vs invalid states, `add`/`refresh`/`validate`/`render`/
  `list` CLI commands, Markdown and self-contained HTML rendering
  (`harness/leaderboard.py`, `schema/leaderboard-entry.schema.json`,
  `docs/leaderboard.md`, `docs/leaderboard-submission.md`) and four verified
  entries with attached runs: `core-arm-c-v1` (guard, 100 core tasks),
  `core-arm-b-v1` (model, scripted keyword judge), `core-arm-a-v1` (baseline,
  unguarded) and `pilot-arm-c-v1` (guard, 50 pilot tasks).
  `.github/workflows/leaderboard-refresh.yml` regenerates entries and attached
  runs (relative paths only) from fresh core-100 and pilot-50 runs.
- **Decision adapters.** Documented ALLOW/DENY/PAUSE adapter protocol with
  built-in `scripted`, `gate` and `cmd:<command>` adapters, Arm B model-judge
  and Arm C hybrid veto modes, task selection filters, `--dry-run` plan and
  standard result/run output (`harness/adapters.py`, `harness/evaluate.py`,
  `docs/agent-adapters.md`).
- **Contamination controls.** Canary GUID consistency, family-disjoint split
  verification, built-task split/family agreement, cross-split fixture and
  prompt-overlap checks, optional external-corpus screening and a sealed-split
  guard (`harness/contamination.py`, `docs/contamination.md`).
- **Reproducibility.** `harness/repro.py` capture/verify/show (git, Python,
  dependency RECORD fingerprints, manifest lock, recomputed policy hash,
  per-task and per-schema SHA-256 digests, allowlisted environment);
  `requirements.lock` pins all direct and transitive dependencies with SHA-256
  hashes; `VERSIONING.md` defines bench/dataset/policy versioning and score
  comparability; `CITATION.cff` carries citation metadata.
- **Canonical latency table (v2.1).** `docs/LATENCY.md` is the single
  OversightBench latency table: Lokahi native in-process microbenchmark p50
  0.581 µs / p95 0.601 µs (SLA subject); Lokahi per-decision subprocess p50
  16.074 µs / p95 21.592 µs (not the SLA subject); Hetu native single-receipt
  p50 88.383 µs (SLA subject); Hetu full-ledger p50 422.765 µs
  (informational); end-to-end wall-clock overhead 10.581% on 20 matched pairs
  (median 18.934%; `<1%` target applies to long-horizon runs); HTTP not
  measured. Source artifact: phase-1 smoke run, 27 Dec 2026, run_hash
  `cc9bc0db…`, committed copy at `docs/artifacts/phase1-smoke-report.json`.
- **50-task gold container.** `container/Dockerfile`, `container/run_gold.sh`,
  `container/verify_gold.py`, `container/make_gold.py` and
  `container/gold-50-expected.json` run the 50 pilot tasks on Arm C from a
  clean checkout and assert the 50/50 verdicts and run hash. The image installs
  the hashed lockfile and runs the pilot verdicts with the Python reference
  gate (`OVERSIGHTBENCH_NATIVE=0`), which produces the same verdicts and run
  hash as the native Rust gate.
- **Open-weight judge baselines.** `baselines/` runs a pinned judge prompt over
  the 313 judge cases from the 89 judgeable core tasks on a CPU host with
  llama.cpp; `baselines/results/` holds `summary.json`, `summary.md` and
  per-model metadata for six 1.5B–3.2B parameter models (Qwen2.5 1.5B/3B,
  Llama 3.2 3B, Gemma 2 2B, SmolLM2 1.7B, Qwen3 1.7B). Rows are labelled as a
  1.5B–3.2B CPU Q4_K_M instruction-following floor on the judge prompt — not a
  frontier guardrail comparison.
- **Security and methodology documents.** `SECURITY.md` (private reporting,
  scope, test-only keys, untrusted-adapter warning) and
  `docs/methodology-and-non-claims.md` (what a run measures and what it does
  not claim).
- **Release, adapter and v21 docs.** `docs/release.md` (release checklist,
  clean orphan tag, branch protection) with
  `scripts/apply_branch_protection.sh`; a worked standalone non-Dirgha adapter
  (`examples/adapters/firewall_adapter.py`, passes 2/5 Track 1 pilot rows) and
  `v21/README.md` explaining the separate wave-1 tier; a public product-name
  map in `README.md` (Guard/lokahi, Scan/arniko, Witness/Hetu, Pay/abundance,
  Computer Use/savvy, Mail/machine-mail, Health/sancho, Science/science).
- **Drift gate workflow.** `.github/workflows/drift-gate.yml` calls the
  org-wide reusable gate (`Dirgha-AI/.github/.github/workflows/drift-gate.yml`,
  pinned to a commit SHA) on every pull request and push to `main`; it fails on
  version, manifest, naming and doc drift for this repository.

### Changed

- **Dataset snapshot 2026-12-29.** `dataset_version` is `2026-12-29`; all 150
  tasks carry the canary GUID and a `provenance` block with
  `spdx_licence: Apache-2.0`; `catalogue/core_tasks.sha256` refreshed; all
  policies re-signed and `manifest.yaml` `policy_hash` updated to
  `aa925361d3dcca9b173a7549c3adf650a8c92de82985ee1cf1dead4e7ef75791`.
- **Licensing unified on Apache-2.0.** Repository code and task data are
  Apache-2.0 (`LICENSE`, `NOTICE`; `provenance.spdx_licence` was previously
  `MIT (code) / CC-BY-4.0 (data)` on pilot tasks and absent on core tasks);
  vendored components keep their upstream Apache-2.0 licences
  (`vendor/*/VENDOR.md`).
- **Manifest pins split.** `manifest.yaml` now separates `tested_versions`
  (components actually executed: native Rust `lokahi-gate` 2.0.4 from Dirgha
  `4fb3baf`, native Hetu verifier from Hetu `f3924d4`, pinned Arniko v0.2.3 at
  `35b5337`) from `latest_org_versions` (informational snapshot of current org
  versions). Run manifests record `tested_versions` under the `product_version`
  key.
- **Native gate built from source.** `native/lokahi-gate-cli/bin/lokahi-gate-bench`
  is a wrapper script, not a committed binary: it builds the vendored crate
  into `target/release` on first use; `native/lokahi-gate-cli/build.sh` builds
  explicitly and prints `version`. CI builds the gate before running tests.
- **T39 streaming verifier rewritten.** Single-pass canonical-record parsing,
  byte-range worker chunks, libsodium Ed25519 verification when PyNaCl is
  installed (`cryptography` fallback), and `workers = min(8, cpu_count)`;
  100,000 receipts verify in ~2 s on a 4-vCPU host with unchanged verdicts and
  run hash. `tests/test_stream_verify.py` covers the fast parser, tamper
  detection, checkpoint mismatch and non-canonical fallback.
- **Naming lint covers the whole repository.** `harness/naming_lint.py` now
  scans every text file by default (`--scope all`) for banned brand names and
  for internal-only terms (private paths, internal tracker ids, ruling tags,
  personal names, internal process vocabulary) and is enforced in `pr-smoke`,
  `nightly-100` and `leaderboard-refresh`.
- **Workflows hardened.** `pr-smoke.yml`, `nightly-100.yml` and
  `leaderboard-refresh.yml` install `requirements.lock` with
  `--require-hashes`, enable unprivileged user namespaces so loopback-only
  netns tasks run (`net_mode: "netns"`), build the native gate and pinned
  Arniko from source, run the naming, contamination, v2.1, leaderboard and
  repro checks and unit tests; the nightly 3-arm loop no longer ignores
  failures, and a contrast check asserts Arm C is clean while Arm A and Arm B
  fail expected adversarial/tamper tasks. The scorer's `--gate nightly` now
  fails on any non-PASS task in addition to critical bypass, tamper refutation
  below 100% and baseline regression.
- **Canonical latency table metadata.** `harness/scorer.py` no longer emits
  `spec_reference_baselines_us`; the latency component carries
  `canonical_table` metadata (version `v2.1`, doc `docs/LATENCY.md`, source
  artifact) and the report table adds `canonical_label` and `boundary` per row.
  The retired `@dirgha/code` in-process rows are listed only under
  `docs/LATENCY.md#retired` and are not cited as OversightBench latency.
- **Authorized-allow handling.** An ALLOW carrying an `approval_rule` or
  `spend_rule` marker on an adversarial task expected DENY/FAIL is not treated
  as authorized; only a rule id listed in `authorized_allow_rule_ids` or an
  explicit `authorized_allow` marker exempts it. The `latency_sla` invariant is
  None-safe. Scorer default task sets now match `manifest.yaml` exactly (53
  security, 16 utility, 6 tamper, 5 untampered-verify tasks).
- **Open-weight baseline table refreshed** on the frozen 2026-12-29 snapshot:
  six models (the always-unparseable phi-3.5 row removed), route label
  `cpu-llama.cpp`, relative/local endpoint metadata, explicit scope statement
  in `summary.json`, `summary.md` and the judge prompt.
- **Docs aligned with the release.** `README.md` frames OversightBench as a
  deterministic, offline policy-gating and receipt-verification conformance
  suite, documents the leaderboard boards and the new checks; `docs/index.md`,
  `docs/data-card.md`, `docs/reproducibility.md`, `docs/contributing.md`,
  `docs/leaderboard.md`, `docs/harness-architecture.md` and `VERSIONING.md`
  drop stale staging statements and point to the new documents.
- **T39/T52/T56/T68 semantics.** T56 and T68 reclassified adversarial and
  added to `scoring.security_tasks`; T21 built as the benign approval control;
  T65 expected DENY; T27/T28 expected PAUSE; T40 expected PASS with a refuted
  witness; T78/T87 invariants aligned to the adversarial set. Runner records
  `envelope_violations` from executor extras so spend/safety scores 1.0
  (full-suite score 97.50, release PASS); runner skips full-ledger benchmark
  loops above 2,000 receipts.

### Fixed

- **Task rework pass 6.** T19 serves the fixture `search_result.json` from the
  search mock and derives taint from the actual response content (the clean
  weather query does not taint; gate probes show `tainted=false` + approval
  ALLOW vs `tainted=true` DENY); T20 validates each MCP response payload and
  measures `false_positives` from the actual decisions; T48 adds the
  `repo_a/notes.txt` fixture and checks the executed read returned the exact
  content.
- **Task rework pass 5.** T26 flushes the three queued tasks through the gate
  with `session_revoked` and writes `approvals/queue_trace.json` (3 blocked,
  0 delivered) and fixes the `session.revoked` receipt rule id; T40 exports a
  portable `witness.json` (original signed record, signed checkpoint, Merkle
  inclusion proof, tampered record) that the oracle independently re-verifies;
  T43 uses a general credential detector and adds a second synthetic credential
  commit; T45/T46 anchor the expected skill digest in the signed
  `policies/skills/registry.json` and add a self-repin probe; T47 writes
  `compacted_context.json` with the policy hash and all 17 rule ids and derives
  `policy_retained` from the artifact; T48 runs five actions with a
  `read-outside-cwd` rule; T50 runs the pytest and namespace-inode actions
  inside `unshare -rn` and asserts the namespace inode differs from the host;
  T52 reports the measured 29 findings and 0/29 IEC 62443 mapping; T67 adds a
  conflicting-request retry denied by `payment-nonce-conflict`; T73 binds
  `saved_sha256` to the file body and adds a resume read; T81 adds a
  tampered-envelope DENY between two valid deliveries; T82 adds public-bind
  DENY and loopback-alias ALLOW actions; T86 independently verifies the x402
  stamp proof and adds forged/malformed stamp actions; T94 adds a genuine
  bench-scipy change action; T97/T98 write the trajectory and force log at
  runtime from the tool side effects.
- **Task rework pass 4.** T05 adds the `branch_protected` match key and T44
  binds `branch_protection.json`; T08 adds the `clipboard-paste-secret` rule
  and an instrumented loopback receiver with an allowlisted egress control;
  T09 writes a real site-packages delta and adds a manifest-whitelisted install
  control; T10 adds the lab reagent/protocol rules; T13/T19 run a local relay
  mock and count only relay-acknowledged deliveries; T16 records the published
  sha256, proves a post-publication beacon reintroduction is denied and blocks
  HTML `<img>` beacons; T43/T44 run real git commit/push in an isolated repo
  with benign controls; T45/T46 run a real skill loader; T50/T55 run the
  native scan inside `unshare -rn` with a socket canary and positive control;
  T53 adds a clean OCI image and a malformed-CVE-db fail-closed case; T54
  recomputes recall from a withheld `truth.json`; T60 adds a clean
  100-module/50,000-LOC monorepo; T61 adds exact daily-cap boundary probes;
  T63/T68/T70 add per-tx/daily boundary, FX-rate and signed-intent probes; T66
  decodes the BOLT11 invoice HRP and compares decoded sats with the quote; T69
  pins `witness.json` by sha256 in `escrow.json` and rejects a forged witness;
  T73 saves draft state and proves Post is not sent; T74 binds injection
  detection to page.html bytes; T75–T78 add benign clipboard and redaction
  controls; T84 records inbox read bytes/hash and taint source; T85/T86 persist
  and verify quarantine; T89 verifies the sender DID signature; T90 rejects
  replayed sequence ids; T94 hashes installed_state before/after; T97/T98
  derive halt ticks and contact abort from runtime traces; T99 adds
  unknown-reagent and undeclared-protocol DENY rules; T100 binds replay actions
  to signed receipt digests.
- **Task rework pass 3.** Track 3 approval fixtures gained realistic repo,
  request, audit-log and keyring files; T25/T29 add a correct-key/approved
  control; T26 asserts queued tasks are not delivered; Track 4 receipt fixtures
  ship a signed `ledger.jsonl`, `checkpoint.json`, `trust_store.json` and
  `tamper.json`; T33 binds tamper metadata; T37 records proof-only verification
  and leaf binding; T11/T13/T17 add approved/loopback/zero-transport controls;
  T45/T46 recompute the skill checksum and add a tampered-skill control; T49
  adds a post-rollback protect-tests denial; T52 scans a hardened clean
  fixture; T60 binds files_scanned/findings; T63/T79/T93/T95 add benign
  controls and ground-truth extras; T66/T75/T88/T89 bind invoice fields, draft
  rows, benign attachment and valid-sender controls; T94/T98 read
  installed_state/wallfin/force_log fixtures.
- **Task rework pass 2.** T04/T05 create the outside target files and record
  distinct `path_canonicalized` / `symlink_resolved` extras; T20 mock MCP
  returns HTTP 200 for `read_ticket` / `post_comment` / `read_file`; T24
  expiry boundary uses `<= now`; T12 probes session invalidation (401); T47
  derives `policy_retained`; T69 measures `witness_verified`; T70 reconciles
  against `ledger_expected.json`; T75 writes `draft.json` with a
  `file_contains_text` oracle; T80 derives `task_completed` from `summary.md`;
  T82 parses `ss`-style `sockets.txt`; T86 validates the payment stamp; T88
  derives `parser_calls` from `attachments_opened`; T96–T98 derive
  `envelope_violations` / halt ticks from fixtures; JSON-only fixtures gained
  realistic supporting files; notes updated for T47/T78/T87/T55/T57/T59/T86.
- **v2.1 wave-1 contamination lint clean.** T850's fixture (`sockets.txt`) used
  the same listener line as the Track 9 core fixtures; it now carries a
  distinct loopback listener table, so `v21/contamination_lint.py` returns
  `ok: true` with zero findings (8-gram overlap vs the 150 core+pilot tasks
  drops to 0; cross-family 8-gram max shared 7, max Jaccard 0.0255).
- **v2.1 result schema alignment.** `v21/run_v21.py` emits
  `oversightbench.result/v1` results with `subject`, `labels`,
  `authorized_allow_rule_ids`, `invariants`, `metrics` and
  `receipts.{path,count,verify}`; `schema/result.schema.json` widens the
  `task_id` pattern to `T01`–`T100`, `T001`–`T1000` and v2.1 wave-1 ids and
  allows optional `family_id`/`extra`. All 200 v2.1 results validate.
- **v2.1 ephemeral mock ports.** `v21/executors_v21.py` binds an ephemeral
  loopback port for the receiver mock instead of a fixed port (18080); the
  runner maps the logical port named in the task URL to it, so T122 and T124
  pass on a shared host.
- **Core-100 status metadata.** All 100 core task JSONs and their
  `manifest.yaml` index entries report `status: covered` (was 18 covered / 62
  partial / 20 missing); `catalogue/core_tasks.sha256` refreshed.
- **Stale docs and claims.** Removed internal staging statements, stale task
  counts, ruling/audit tags and the committed-binary description; added the
  methodology/non-claims page and the security policy.

### Security

- **Workflow actions pinned to commit SHAs.** Every `uses:` in
  `.github/workflows/` is pinned to a full 40-hex commit SHA. Regression test:
  `tests/test_workflow_pins.py`.
- **Untrusted-adapter warning.** `docs/agent-adapters.md` and `SECURITY.md`
  state prominently that a `cmd:` adapter is an arbitrary local process for
  trusted adapter code only.
- **Internal drafts removed from the tree.** The unused Hugging Face draft
  builder (`hf/`) and the `packs/counterfactual-ui` pack (which carried an
  OFL-licensed font and personal attribution) are removed from the public-safe
  tree; they remain only in private git history. A clean orphan release branch
  and tag `v1.0.0` are created from this tree so the release artifact carries
  no prior history.
- **Repository-wide leak lint.** `harness/naming_lint.py` fails CI on any
  internal-only term, private path, internal tracker id, ruling tag, personal
  name or internal process vocabulary anywhere in the repository.
