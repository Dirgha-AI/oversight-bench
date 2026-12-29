# Vendored Dirgha crates (native Rust `lokahi-gate`)

- **Source:** `Dirgha-AI/dirgha` (Apache-2.0), commit `4fb3baf058b50220ff956c01917530e55e10c73a` (2026-12-26), the same commit pinned in `manifest.yaml` (`tested_versions.lokahi_gate`).
- **Crates:** `crates/lokahi-gate` (package `lokahi-gate` 2.0.4, the native Rust gate — the latency SLA subject) and its only workspace dependency `crates/dirgha-core` (package `dirgha-core` 2.0.4).
- **What was copied:** `crates/lokahi-gate/{Cargo.toml,src,examples}` and `crates/dirgha-core/{Cargo.toml,src}` plus the upstream `LICENSE`. Upstream `tests/` and `examples/` fixtures are not needed for the bench binary and were left out (except `crates/lokahi-gate/examples`, kept for provenance).
- **What was changed:** nothing in the crate sources. `vendor/dirgha/Cargo.toml` is a reduced workspace manifest (the two crates only) carrying the upstream `[workspace.package]` and `[workspace.dependencies]` values; the workspace `authors` field and the `LICENSE` copyright line name `Dirgha-AI` instead of an individual author.
- **Consumer:** `native/lokahi-gate-cli/` (binary `lokahi-gate-bench`) wraps `lokahi_gate::evaluate_proposal_with_context` behind the bench gate contract (`harness/native_gate.py`).
- **Rebuild:** `bash native/lokahi-gate-cli/build.sh` (needs crates.io access for the dependency graph; the compiled binary stays in `target/release` and is never committed — `native/lokahi-gate-cli/bin/lokahi-gate-bench` is a wrapper that runs it and builds it on first use).
