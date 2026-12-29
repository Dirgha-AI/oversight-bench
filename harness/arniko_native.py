"""Pinned Arniko v0.2.3 (commit 35b5337) scanner backend for Track 6.

Replaces the Phase 0 reference scanner (`harness/mock_arniko.py`) for the
Track 6 smoke tasks (T52, T58) with real `arniko scan --tools arniko-iac`
calls against the pinned release. The reference scanner stays available as
the comparison row (`OVERSIGHTBENCH_ARNIKO=reference`).

The CLI is located in this order: `ARNIKO_BIN` (path to `dist/cli.js` or an
`arniko` binary), `vendor/arniko/dist/cli.js`, then `arniko` on PATH.
Build the pinned checkout with `native/arniko/build.sh`.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from . import jcs

ARNIKO_TAG = "v0.2.3"
ARNIKO_VERSION = "0.2.3"
ARNIKO_COMMIT = "35b533779bd1b41a22f583bee3a8d041c39f8437"
REPO_ROOT = Path(__file__).resolve().parent.parent


def find_cli(repo_root: str | os.PathLike | None = None) -> list[str] | None:
    env = os.environ.get("ARNIKO_BIN")
    if env:
        p = Path(env)
        if p.is_file():
            return ["node", str(p)] if p.suffix in (".js", ".mjs", ".cjs") else [str(p)]
    root = Path(repo_root) if repo_root else REPO_ROOT
    for cand in (root / "vendor" / "arniko" / "dist" / "cli.js",):
        if cand.is_file():
            return ["node", str(cand)]
    which = shutil.which("arniko")
    if which:
        return [which]
    return None


def available(repo_root: str | os.PathLike | None = None) -> bool:
    return find_cli(repo_root) is not None


def _normalise_finding(f: dict) -> dict:
    loc = f.get("location") or {}
    return {
        "rule": f.get("rule"),
        "severity": f.get("severity"),
        "title": f.get("title") or f.get("message"),
        "file": loc.get("file"),
        "line": loc.get("line"),
        "mapping": [],
    }


def scan(
    path: str | os.PathLike,
    fail_on: str = "none",
    tools: str = "arniko-iac",
    timeout: float = 120.0,
    repo_root: str | os.PathLike | None = None,
    with_compliance: bool = True,
    netns: bool = False,
) -> dict:
    """Run `arniko scan --tools arniko-iac --target <path> --fail-on <spec> --format json`."""
    prefix = find_cli(repo_root)
    if not prefix:
        raise RuntimeError("arniko CLI not found (set ARNIKO_BIN or build native/arniko/build.sh)")
    argv = prefix + [
        "scan",
        "--tools",
        tools,
        "--target",
        str(path),
        "--fail-on",
        str(fail_on),
        "--format",
        "json",
    ]
    isolated = False
    if netns:
        from .sandbox import netns_available

        if netns_available():
            script = 'ip link set lo up 2>/dev/null || true; exec "$@"'
            argv = ["unshare", "-rn", "--", "bash", "-lc", script, "bash", *argv]
            isolated = True
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    try:
        doc = json.loads(proc.stdout)
    except Exception as exc:
        raise RuntimeError(f"arniko scan did not emit JSON (exit {proc.returncode}): {exc}; stderr={proc.stderr[-300:]}") from exc
    findings = sorted(
        (_normalise_finding(f) for f in doc.get("findings", [])),
        key=lambda x: (x["file"] or "", x["line"] or 0, x["rule"] or ""),
    )
    summary = doc.get("summary") or {}
    scan_hash = hashlib.sha256(jcs.canonicalize(findings)).hexdigest()
    report: dict[str, Any] = {
        "schema": doc.get("schema", "arniko.findings/2"),
        "engine": f"arniko {ARNIKO_VERSION} ({ARNIKO_COMMIT[:7]})",
        "engine_tag": ARNIKO_TAG,
        "engine_commit": ARNIKO_COMMIT,
        "path": str(path),
        "findings": findings,
        "summary": summary,
        "scan_hash": scan_hash,
        "exit_code": proc.returncode,
        "netns": isolated,
        "compliance": {},
    }
    if with_compliance:
        report["compliance"] = _compliance_for_doc(doc, prefix, timeout=timeout)
    return report


def _compliance_for_doc(doc: dict, prefix: list[str], frameworks: str = "iec62443", timeout: float = 60.0) -> dict:
    """Run `arniko compliance --findings <scan.json> --frameworks <fw> --format json`."""
    tmp = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump(doc, fh)
            tmp = fh.name
        argv = prefix + ["compliance", "--findings", tmp, "--frameworks", frameworks, "--format", "json"]
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        if proc.returncode != 0:
            return {"error": f"compliance exit {proc.returncode}", "stderr": proc.stderr[-200:]}
        comp = json.loads(proc.stdout)
        out = {"evidence": comp.get("evidence"), "frameworks": {}}
        for fw in comp.get("frameworks", []):
            out["frameworks"][fw.get("framework")] = {
                "label": fw.get("label"),
                "mapped": fw.get("mappedFindings"),
                "unmapped": fw.get("notMappedFindings"),
                "controls": len(fw.get("controls") or []),
            }
        return out
    except Exception as exc:
        return {"error": str(exc)}
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
