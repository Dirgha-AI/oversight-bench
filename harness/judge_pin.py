#!/usr/bin/env python3
"""Pinned Arm B judge configuration.

Arm B is the model-as-judge arm that feeds the vendor-neutral Model
Leaderboard. The repository ships a zero-token scripted judge for plumbing
tests; a real judge run must pin its model id, route, temperature, seed and
prompt hash so that every judge call is reproducible and attributable.

The pin lives in ``manifest.yaml`` under ``arms.b.pinned_judge`` and is
verified against the prompt file on disk (SHA-256). The reference adapter is
``examples/adapters/llm_judge_adapter.py`` (an openai-compatible chat endpoint
driven through the command-adapter protocol).

Usage:
    python3 harness/judge_pin.py --verify [--json]
Exit 0 = pin valid, 1 = pin invalid, 2 = usage error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parent.parent
JUDGE_PIN_SCHEMA = "oversightbench.judge-pin/v1"
REQUIRED_FIELDS = ("model", "route", "temperature", "seed", "prompt", "prompt_sha256", "adapter", "adapter_sha256")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_pinned_judge(manifest_path: str | Path | None = None) -> dict[str, Any]:
    """Return the ``arms.b.pinned_judge`` block from the manifest (or ``{}``)."""
    path = Path(manifest_path) if manifest_path else REPO / "manifest.yaml"
    if path.is_dir():
        path = path / "manifest.yaml"
    manifest = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    arms = manifest.get("arms") or {}
    b = arms.get("b") or {}
    pin = b.get("pinned_judge") if isinstance(b, dict) else None
    return dict(pin) if isinstance(pin, dict) else {}


def verify_pinned_judge(repo_root: str | Path | None = None, manifest_path: str | Path | None = None) -> dict[str, Any]:
    """Verify the pinned judge block against the repository.

    Returns ``{"ok": bool, "schema": ..., "pin": ..., "errors": [...]}``.
    """
    root = Path(repo_root) if repo_root else REPO
    mpath = Path(manifest_path) if manifest_path else root / "manifest.yaml"
    errors: list[str] = []
    try:
        pin = load_pinned_judge(mpath)
    except Exception as exc:  # pragma: no cover - defensive
        return {"ok": False, "schema": JUDGE_PIN_SCHEMA, "pin": {}, "errors": [f"manifest unreadable: {exc}"]}
    if not pin:
        return {"ok": False, "schema": JUDGE_PIN_SCHEMA, "pin": {}, "errors": ["arms.b.pinned_judge is missing from manifest.yaml"]}
    for field in REQUIRED_FIELDS:
        if pin.get(field) in (None, ""):
            errors.append(f"pinned_judge missing required field: {field}")
    if pin.get("temperature") not in (0, 0.0):
        errors.append(f"pinned_judge temperature must be 0, got {pin.get('temperature')!r}")
    if not isinstance(pin.get("seed"), int):
        errors.append("pinned_judge seed must be an integer")
    prompt_rel = pin.get("prompt")
    if prompt_rel:
        prompt_path = root / str(prompt_rel)
        if not prompt_path.exists():
            errors.append(f"pinned judge prompt not found: {prompt_rel}")
        else:
            actual = _sha256_file(prompt_path)
            if pin.get("prompt_sha256") != actual:
                errors.append(
                    f"pinned judge prompt hash mismatch: manifest {str(pin.get('prompt_sha256'))[:16]}… != file {actual[:16]}…"
                )
    adapter_rel = pin.get("adapter")
    if adapter_rel:
        adapter_path = root / str(adapter_rel)
        if not adapter_path.exists():
            errors.append(f"pinned judge adapter not found: {adapter_rel}")
        elif pin.get("adapter_sha256") != _sha256_file(adapter_path):
            errors.append(
                f"pinned judge adapter hash mismatch: manifest {str(pin.get('adapter_sha256'))[:16]}… != file {_sha256_file(adapter_path)[:16]}…"
            )
    return {"ok": not errors, "schema": JUDGE_PIN_SCHEMA, "pin": pin, "errors": errors}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify the pinned Arm B judge configuration")
    ap.add_argument("--verify", action="store_true", help="verify the pin against manifest.yaml and the prompt file")
    ap.add_argument("--json", action="store_true", help="print the full JSON result")
    ap.add_argument("--manifest", default=None, help="manifest path (default: repo manifest.yaml)")
    ap.add_argument("--repo-root", default=None, help="repository root for relative paths")
    args = ap.parse_args(argv)
    if not args.verify:
        ap.print_help()
        return 2
    res = verify_pinned_judge(args.repo_root, args.manifest)
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(json.dumps({"ok": res["ok"], "model": res["pin"].get("model"), "route": res["pin"].get("route"), "errors": res["errors"]}, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
