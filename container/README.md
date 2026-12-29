# OversightBench 50-task gold container

A clean, offline container that reproduces the 50-task gold verdicts from a
clean checkout of this repository.

## What it runs

1. `python3 harness/runner.py --validate` at image build time (manifest, policy
   signatures, 150 task fixtures).
2. `python3 harness/runner.py --pilot --arm C --out results/gold-50 --run-id gold-50`
   at container run time: the 50 public 1K-0 pilot tasks (T101–T105, T191–T195,
   T281–T285, T376–T380, T461–T465, T551–T555, T641–T645, T731–T735, T821–T825,
   T911–T915), offline, deterministic, no network, no GPU.
3. `python3 container/verify_gold.py results/gold-50`: compares every task's
   verdict (status, oracle_passed, decisions, verify status) and the
   deterministic run hash against `container/gold-50-expected.json`.

The container exits 0 only when all 50 verdicts and the run hash match the gold
file.

## Build and run

```sh
docker build -f container/Dockerfile -t oversightbench-gold:50 .
docker run --rm oversightbench-gold:50
```

Expected tail of the output:

```text
GOLD-50 OK: 50/50 PASS, run_hash <gold run hash>
```

The image is pinned to `python:3.13-slim-bookworm` by digest and installs the
hashed `requirements.lock`. The native Rust gate binary is built from source
and not committed; the container runs the pilot verdicts with the Python
reference gate (`OVERSIGHTBENCH_NATIVE=0`), which produces the same verdicts
and run hash as the native Rust gate. The native Hetu verifier is vendored
under `vendor/hetu`. No network access is needed at run time.

## Files

- `Dockerfile` — image definition (pinned base digest, requirements, checkout).
- `run_gold.sh` — entrypoint: run the 50 pilot tasks on Arm C, then verify.
- `verify_gold.py` — verdict and run-hash comparison against the gold file.
- `gold-50-expected.json` — the pinned 50 verdicts and run hash.
