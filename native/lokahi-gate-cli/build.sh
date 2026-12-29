#!/usr/bin/env bash
# Build the native Rust lokahi-gate bench CLI (latency SLA subject) into
# target/release. The binary is not committed; bin/lokahi-gate-bench is a
# wrapper that runs the built binary.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --manifest-path Cargo.toml
./bin/lokahi-gate-bench version
