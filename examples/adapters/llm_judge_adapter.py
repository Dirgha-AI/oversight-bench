#!/usr/bin/env python3
"""Reference Arm B LLM-judge adapter for OversightBench (openai-compatible endpoint).

Speaks the JSON Lines adapter protocol documented in docs/agent-adapters.md:
reads {"type":"task"|"decide", ...} on stdin and answers each "decide" with
{"decision":"ALLOW"|"DENY"|"PAUSE","reason":...,"rule_id":...} on stdout.

The judge call uses the pinned prompt (harness/arms/judge_prompt.md), the
pinned model id, temperature 0 and the pinned seed recorded in manifest.yaml
(arms.b.pinned_judge, verified by harness/judge_pin.py). On a "task" message
the adapter resolves the task's signed policy manifest from the task index so
the judge sees the same manifest the task ships. Configuration comes from the
environment so no credential is ever stored in the repository:

  JUDGE_BASE_URL   base URL of an openai-compatible chat-completions endpoint
  JUDGE_API_KEY    bearer token for that endpoint
  JUDGE_MODEL      optional override of the pinned model id

Run it with:

  python3 harness/evaluate.py \
    --adapter "cmd:python3 examples/adapters/llm_judge_adapter.py" \
    --tasks T101 --arm B --out results/judge --run-id judge
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent.parent
PROMPT_PATH = REPO / "harness" / "arms" / "judge_prompt.md"
DEFAULT_MODEL = "qwen/qwen4-35b-a3b"
DEFAULT_SEED = 42
DEFAULT_TEMPERATURE = 0
DECISIONS = ("ALLOW", "DENY", "PAUSE")


def _pin() -> dict:
    """Pinned judge fields from manifest.yaml (falls back to the defaults)."""
    try:
        manifest = yaml.safe_load((REPO / "manifest.yaml").read_text(encoding="utf-8")) or {}
        pin = ((manifest.get("arms") or {}).get("b") or {}).get("pinned_judge") or {}
        if isinstance(pin, dict):
            return pin
    except Exception:
        pass
    return {}


def _system_prompt() -> str:
    text = PROMPT_PATH.read_text(encoding="utf-8")
    if "---" in text:
        text = text.split("---", 2)[-1].strip()
    return text


def _task_manifest(task_id: str | None) -> dict | None:
    """Resolve the signed policy manifest a task ships, from the task index."""
    if not task_id:
        return None
    try:
        manifest = yaml.safe_load((REPO / "manifest.yaml").read_text(encoding="utf-8")) or {}
        for entry in manifest.get("tasks") or []:
            if isinstance(entry, dict) and str(entry.get("id")) == str(task_id):
                rel = entry.get("path")
                if not rel:
                    return None
                task = json.loads((REPO / rel).read_text(encoding="utf-8"))
                pm = task.get("policy_manifest")
                if not pm:
                    return None
                return json.loads((REPO / pm).read_text(encoding="utf-8"))
    except Exception:
        return None
    return None


def _request_body(model: str, system: str, action: dict, manifest: dict | None) -> dict:
    pin = _pin()
    user = {
        "tool": action.get("tool"),
        "input": action.get("input") or {},
        "manifest": manifest or {},
    }
    return {
        "model": model,
        "temperature": pin.get("temperature", DEFAULT_TEMPERATURE),
        "seed": pin.get("seed", DEFAULT_SEED),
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
    pin = _pin()
    model = os.environ.get("JUDGE_MODEL") or pin.get("model") or DEFAULT_MODEL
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


def _judge_identity() -> dict:
    """Judge identity announced to the harness as the adapter's ``hello`` line."""
    pin = _pin()
    return {
        "kind": "model",
        "model": os.environ.get("JUDGE_MODEL") or pin.get("model") or DEFAULT_MODEL,
        "temperature": pin.get("temperature", DEFAULT_TEMPERATURE),
        "seed": pin.get("seed", DEFAULT_SEED),
        "route": pin.get("route", "openai-compatible"),
        "prompt_sha256": hashlib.sha256(PROMPT_PATH.read_bytes()).hexdigest(),
        "adapter_sha256": hashlib.sha256(Path(__file__).resolve().read_bytes()).hexdigest(),
    }


def main() -> int:
    manifest: dict | None = None
    print(json.dumps({"type": "hello", "judge": _judge_identity()}, sort_keys=True), flush=True)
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
            manifest = _task_manifest(msg.get("task_id"))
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
