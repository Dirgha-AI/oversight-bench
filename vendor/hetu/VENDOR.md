# Vendored Hetu verifier (native Hetu)

- **Source:** `Dirgha-AI/Hetu` (Apache-2.0), commit `f3924d4c99959760b0f8cfc8ec5014bb3db787f2` (2026-12-24), the commit pinned in `manifest.yaml` (`tested_versions.hetu_verifier`).
- **Files copied verbatim:**
  - `hetu-subnet/verifier/verify_witness.py` — the native Hetu verifier (`hetu-witness/1`): RFC 8785 `canonicalise` (integer-only, floats refused), BLAKE3 digest, Ed25519 via `cryptography`, integer scoring.
  - `hetu-subnet/schemas/witness.schema.json`, `hetu-subnet/schemas/manifest.schema.json` — schemas `verify_witness.py` resolves relative to its own path.
  - `hetu-subnet/ledger/merkle.py` — RFC 6962 leaf/node hashing and tree root (`merkle_hash`).
  - `hetu-subnet/ledger/ed25519.py` — stdlib RFC 8032 Ed25519 verification (fallback).
  - `LICENSE` — upstream Apache-2.0.
- **What was changed:** two comments in `verify_witness.py` that named an individual decision-maker were reworded to refer to the project defaults; no code changed.
- **Consumer:** `harness/hetu_native.py` loads `verify_witness.py` by file path (no `sys.path` pollution) and verifies the bench's `dirgha.receipt/v1` ledger with Hetu's own `canonicalise`, Ed25519 verification (the `cryptography` path `verify_witness.py` uses) and `merkle_hash`. The bench wrapper `hetu verify` (`harness/verify.py`) stays the CLI; the native Hetu verifier is the verification SLA subject.
- **Python deps:** `cryptography` (present), `blake3` (imported by `verify_witness.py` at call time; only needed for witness digests, not for the receipt-ledger path), `jsonschema` (present).
