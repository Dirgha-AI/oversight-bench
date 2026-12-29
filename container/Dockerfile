# OversightBench 50-task gold container.
#
# Build from a clean checkout of Dirgha-AI/oversight-bench:
#   docker build -f container/Dockerfile -t oversightbench-gold:50 .
# Run:
#   docker run --rm oversightbench-gold:50
#
# The image validates the checkout, runs the 50 pilot tasks on Arm C (offline,
# deterministic, no network, no GPU) and asserts the 50/50 verdicts and run
# hash against container/gold-50-expected.json.
FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /repo

COPY requirements.txt requirements.lock ./
RUN python3 -m pip install --no-cache-dir --require-hashes -r requirements.lock

COPY . .

# The 50 pilot verdicts and run hash are identical with the native Rust gate
# and the Python reference gate; the native binary is built in CI, not committed.
ENV OVERSIGHTBENCH_NATIVE=0
RUN python3 harness/runner.py --validate >/dev/null

ENTRYPOINT ["bash", "container/run_gold.sh"]
