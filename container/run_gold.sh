#!/usr/bin/env bash
# Run the 50-task gold suite on Arm C from a clean checkout and verify the
# 50/50 verdicts against container/gold-50-expected.json.
set -euo pipefail
cd "$(dirname "$0")/.."

OUT="results/gold-50"
RUN_ID="${GOLD_RUN_ID:-gold-50}"

rm -rf "$OUT"
python3 harness/runner.py --pilot --arm C --out "$OUT" --run-id "$RUN_ID"
python3 container/verify_gold.py "$OUT"
