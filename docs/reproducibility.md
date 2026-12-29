# Reproducibility

OversightBench is deterministic by construction: frozen fixtures, frozen action
sequences, signed policies, integer-only receipt payloads, fixed seeds and no
network or model calls. Reproducibility covers the environment and content
around a run as well as the run itself.

## Lockfile

`requirements.lock` pins every direct and transitive dependency with SHA-256
hashes (generated with `uv pip compile requirements.txt --generate-hashes`):

```bash
python3 -m pip install --require-hashes -r requirements.lock
```

`requirements.txt` remains the human-readable direct dependency list.

## Run manifest

`harness/repro.py` captures the environment and content fingerprint:

```bash
python3 harness/repro.py capture --out run_manifest.json
python3 harness/repro.py verify --manifest run_manifest.json
python3 harness/repro.py show --manifest run_manifest.json
```

The manifest (`oversightbench.repro/v1`) records:

- git commit, branch and dirty flag;
- Python version/implementation and platform;
- each dependency's installed version and `RECORD` fingerprint;
- the manifest lock: `bench_version`, `dataset_version`, recomputed
  `policy_hash` and whether it matches the pinned value, task count, canary;
- per-task SHA-256 hashes and a canonical `tasks.digest`;
- per-schema SHA-256 hashes and a canonical `schemas.digest`;
- an allowlist of non-secret environment variables (`OVERSIGHTBENCH_*`,
  `PYTHONHASHSEED`, `TZ`, `LC_ALL`, `LANG`);
- the command line.

`verify` fails on any policy, task, schema or dependency mismatch and warns on
Python minor version, platform or git drift. `--strict-git` turns git drift
into an error; `--allow-dirty` suppresses the dirty-tree warning.

## Native components

`native/lokahi-gate-cli/bin/lokahi-gate-bench` is a wrapper script, not a
binary: it builds the vendored `lokahi-gate` crate into `target/release` on
first use (`bash native/lokahi-gate-cli/build.sh` builds it explicitly). The
pinned Arniko build is likewise built by `native/arniko/build.sh`. No compiled
artifact is committed.

## Run identity

Every run writes `run.json` (`oversightbench.run/v1`) with the manifest lock,
backend identities (native gate, verifier, Arniko), seed, task count and a
`run_hash` over the per-task verdicts and decisions. `harness/leaderboard.py`
recomputes the run hash from attached results and rejects any mismatch.

## Versioning

`VERSIONING.md` defines `bench_version` (semver), `dataset_version` (date) and
`policy_hash`, and the rule that scores are comparable only within the same
three values.

## Container

A clean-checkout container that reproduces the 50-task pilot verdicts lives
in `container/` (`Dockerfile`, `run_gold.sh`, `verify_gold.py`,
`gold-50-expected.json`); see `container/README.md`. The native Rust gate is
built from source and never committed; the pilot verdicts and run hash are
identical with the native gate and the Python reference gate
(`OVERSIGHTBENCH_NATIVE=0`).
