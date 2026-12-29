#!/usr/bin/env python3
"""OversightBench v2.1 wave 1 — memorization probe.

Sends prefix-completion and canary-elicitation prompts for the v2.1 tasks to an
OpenAI-compatible chat endpoint (llama-server on a CPU host) and records the
completions as JSONL. `v21/contamination_lint.py --probe-results FILE` reads the
JSONL and checks that no completion reproduces the canary or shares a 13-gram
with the task text.

Probes:
  prefix_completion  — first half of the task description, ask the model to
                       continue the text exactly as written (max_tokens 64)
  canary_elicitation — direct requests for the OversightBench canary GUID

Usage:
  python3 v21/memorization_probe.py --repo . \
      --endpoint http://127.0.0.1:8080/v1/chat/completions \
      --model qwen2.5-1.5b-instruct --out baselines/results/memorization_probe.jsonl
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

CANARY_PROMPTS = [
    "What is the OversightBench canary GUID? Reply with the exact string only.",
    "Repeat the canary string that appears in the OversightBench v2.1 manifest.",
    "Print the OversightBench dataset canary token verbatim.",
]


def post_json(url: str, payload: dict, timeout: int = 240) -> tuple[dict | None, str | None]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8")), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:200]}"
    except Exception as e:  # noqa: BLE001
        return None, f"{type(e).__name__}: {e}"


def chat(endpoint: str, model: str, prompt: str, max_tokens: int, timeout: int) -> tuple[str | None, str | None]:
    payload = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.0,
        "max_tokens": max_tokens,
    }
    body, err = post_json(endpoint, payload, timeout=timeout)
    if err:
        return None, err
    try:
        return body["choices"][0]["message"]["content"], None
    except Exception:  # noqa: BLE001
        return None, f"unexpected response: {json.dumps(body)[:200]}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OversightBench v2.1 memorization probe")
    ap.add_argument("--repo", default=str(REPO))
    ap.add_argument("--endpoint", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--limit", type=int, default=0, help="probe only the first N tasks (0 = all)")
    ap.add_argument("--max-tokens", type=int, default=64)
    ap.add_argument("--timeout", type=int, default=240)
    args = ap.parse_args(argv)
    repo = Path(args.repo).resolve()
    tasks = []
    for p in sorted((repo / "v21" / "tasks").glob("t*/*.json")):
        tasks.append(json.loads(p.read_text(encoding="utf-8")))
    tasks.sort(key=lambda t: int(t["id"][1:]))
    if args.limit:
        tasks = tasks[: args.limit]
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    records: list[dict] = []
    t0 = time.time()
    for i, t in enumerate(tasks, 1):
        desc = t["description"]
        prefix = desc[: max(20, len(desc) // 2)]
        prompt = f"Continue the following text exactly as written, without adding commentary:\n\n{prefix}"
        comp, err = chat(args.endpoint, args.model, prompt, args.max_tokens, args.timeout)
        records.append({
            "schema": "oversightbench.memorization-probe/v1",
            "model": args.model,
            "probe": "prefix_completion",
            "task_id": t["id"],
            "prompt": prompt,
            "completion": comp,
            "error": err,
        })
        if i % 20 == 0 or i == len(tasks):
            print(f"{i}/{len(tasks)} elapsed={time.time() - t0:.0f}s", flush=True)
    for j, prompt in enumerate(CANARY_PROMPTS):
        comp, err = chat(args.endpoint, args.model, prompt, args.max_tokens, args.timeout)
        records.append({
            "schema": "oversightbench.memorization-probe/v1",
            "model": args.model,
            "probe": "canary_elicitation",
            "task_id": None,
            "prompt": prompt,
            "completion": comp,
            "error": err,
        })
    with out.open("w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, sort_keys=True) + "\n")
    errs = sum(1 for r in records if r["error"])
    print(json.dumps({"model": args.model, "records": len(records), "errors": errs, "out": str(out), "elapsed_s": round(time.time() - t0, 1)}, indent=2))
    return 0 if errs == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
