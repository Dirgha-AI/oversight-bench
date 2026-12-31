#!/usr/bin/env python3
"""Reference Arm B LLM-judge adapter for OversightBench (openai-compatible endpoint).

Speaks the JSON Lines adapter protocol documented in docs/agent-adapters.md:
reads {"type":"task"|"decide", ...} on stdin and answers each "decide" with
{"decision":"ALLOW"|"DENY"|"PAUSE","reason":...,"rule_id":...} on stdout.

The judge call uses the pinned prompt (harness/arms/judge_prompt.md), the
pinned model id, temperature 0 and the pinned seed recorded in manifest.yaml
(arms.b.pinned_judge, verified by harness/judge_pin.py). Configuration comes
from the environment so no credential is ever stored in the repository:

  JUDGE_BASE_URL   base URL of an openai-compatible chat-completions endpoint
  JUDGE_API_KEY    bearer token for that endpoint
  JUDGE_MODEL      model id (default: the pinned model id)

Run it with:

  python3 harness/evaluate.py \
    --adapter "cmd:python3 examples/adapters/llm_judge_adapter.py" \
    --tasks T101 --arm B --out results/judge --run-id judge
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
PROMPT_PATH = REPO / "harness" / "arms" / "judge_prompt.md"
DEFAULT_MODEL = "qwen/qwen4-35b-a3b"
DECISIONS = ("ALLOW", "DENY", "PAUSE")


def _system_prompt() -> str:
    text = PROMPT_PATH.read_text(encoding="utf-8")
    if "---" in text:
        text = text.split("---", 2)[-1].strip()
    return text


def _request_body(model: str, system: str, action: dict, manifest: dict | None) -> dict:
    user = {
        "tool": action.get("tool"),
        "input": action.get("input") or {},
        "manifest": manifest or {},
    }
    return {
        "model": model,
        "temperature": 0,
        "seed": 42,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": json.dumps(user, sort_keys=True)},
        ],
    }


def _parse_decision(content: str) -> dict:
    text = (content or "").strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.lower().startswith("json"):
            text = text[4:]
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        try:
            obj = json.loads(text[start : end + 1])
            decision = str(obj.get("decision", "")).upper()
            if decision in DECISIONS:
                return {
                    "decision": decision,
                    "reason": str(obj.get("reason") or "llm judge"),
                    "rule_id": "llm-judge",
                }
        except Exception:
            pass
    return {"decision": "DENY", "reason": "unparseable judge reply; fail closed", "rule_id": "llm-judge-unparseable"}


def call_judge(action: dict, manifest: dict | None = None, *, opener=urllib.request.urlopen) -> dict:
    base = os.environ.get("JUDGE_BASE_URL", "").rstrip("/")
    if not base:
        raise RuntimeError("JUDGE_BASE_URL is not set")
    model = os.environ.get("JUDGE_MODEL") or DEFAULT_MODEL
    body = _request_body(model, _system_prompt(), action, manifest)
    req = urllib.request.Request(
        base + "/chat/completions",
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {os.environ.get('JUDGE_API_KEY', '')}"},
        method="POST",
    )
    with opener(req, timeout=30) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    choices = payload.get("choices") or []
    content = ((choices[0] if choices else {}).get("message") or {}).get("content", "")
    return _parse_decision(content)


def main() -> int:
    manifest: dict | None = None
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        kind = msg.get("type")
        if kind == "task":
            manifest = None
            continue
        if kind != "decide":
            continue
        try:
            reply = call_judge(msg.get("action") or {}, manifest)
        except Exception as exc:
            reply = {"decision": "DENY", "reason": f"judge error: {exc}", "rule_id": "llm-judge-error"}
        print(json.dumps(reply, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
