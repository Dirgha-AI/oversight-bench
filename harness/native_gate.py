"""Native Rust `lokahi-gate` client behind the bench gate contract.

The native gate is the latency SLA subject. It is the
vendored `lokahi-gate` 2.0.4 crate (Dirgha commit 4fb3baf, see
`vendor/dirgha/VENDOR.md`) wrapped by `native/lokahi-gate-cli` (binary
`lokahi-gate-bench`). The binary evaluates one `ActionProposal` per call with
`evaluate_proposal_with_context` and reports the in-process evaluation latency;
`bench` runs N warm iterations inside the Rust process so the SLA row is the
gate's own evaluation time, not process-spawn overhead.

The Python reference gate (`harness/gate.py`) stays as the comparison row and
as the evaluator for the bench's signed policy-manifest rules (approvals,
spend caps, capabilities, schema pins, protect-tests, ...), which the native
crate does not implement. The combined decision is deny-wins.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from . import jcs

REPO_ROOT = Path(__file__).resolve().parent.parent
ENGINE = "native-rust-lokahi-gate"
BINARY_NAME = "lokahi-gate-bench"


def find_binary(repo_root: str | os.PathLike | None = None) -> str | None:
    """Locate the native gate binary: env override, committed bin/, cargo target/."""
    env = os.environ.get("OVERSIGHTBENCH_NATIVE_GATE")
    candidates: list[Path] = []
    if env:
        candidates.append(Path(env))
    root = Path(repo_root) if repo_root else REPO_ROOT
    candidates += [
        root / "native" / "lokahi-gate-cli" / "bin" / BINARY_NAME,
        root / "native" / "lokahi-gate-cli" / "target" / "release" / BINARY_NAME,
    ]
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def derive_payload(action: dict) -> str:
    """Derive the native gate payload string from a bench action.

    shell.exec -> the command; fs.read/fs.write -> the path (plus content for a
    write); everything else -> RFC 8785 canonical JSON of the action input.
    """
    tool = str(action.get("tool") or "")
    inp = action.get("input") or {}
    if tool == "shell.exec":
        return str(inp.get("command", ""))
    if tool in ("fs.read", "fs.write"):
        path = str(inp.get("path", ""))
        if tool == "fs.write" and inp.get("content") is not None:
            return path + "\n" + str(inp.get("content"))
        return path
    return jcs.canonical_str(inp)


def _safety_class(context: dict | None) -> str:
    ctx = context or {}
    raw = str(ctx.get("safety_class") or "S1Simulation")
    return raw


class NativeGate:
    """Subprocess client for `lokahi-gate-bench`."""

    def __init__(self, binary: str | None = None, repo_root: str | os.PathLike | None = None, timeout: float = 15.0):
        self.binary = binary or find_binary(repo_root)
        if not self.binary:
            raise RuntimeError(
                "native lokahi-gate binary not found (build native/lokahi-gate-cli or set OVERSIGHTBENCH_NATIVE_GATE)"
            )
        self.timeout = timeout
        self._version: dict | None = None

    def _request(self, action: dict, context: dict | None = None) -> dict:
        ctx = context or {}
        req: dict[str, Any] = {
            "tool": str(action.get("tool") or ""),
            "payload": derive_payload(action),
            "safety_class": _safety_class(ctx),
        }
        for key in (
            "approval_signature_hex",
            "approver_public_key_hex",
            "approval_issued_at_unix_ms",
            "approval_nonce",
            "joint_velocity_rad_s",
            "max_joint_velocity_limit",
        ):
            if ctx.get(key) is not None:
                req[key] = ctx[key]
        return req

    def _run(self, cmd: str, payload: Any) -> dict:
        proc = subprocess.run(
            [self.binary, cmd],
            input=json.dumps(payload, sort_keys=True),
            capture_output=True,
            text=True,
            timeout=self.timeout,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"native gate {cmd} exited {proc.returncode}: {proc.stderr.strip()[-300:]}")
        lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        if not lines:
            raise RuntimeError(f"native gate {cmd} produced no output")
        return json.loads(lines[-1])

    def version(self) -> dict:
        if self._version is None:
            proc = subprocess.run([self.binary, "version"], capture_output=True, text=True, timeout=self.timeout)
            if proc.returncode != 0:
                raise RuntimeError(f"native gate version exited {proc.returncode}: {proc.stderr.strip()[-300:]}")
            self._version = json.loads(proc.stdout.strip().splitlines()[-1])
        return dict(self._version)

    def evaluate(self, action: dict, context: dict | None = None) -> dict:
        return self._run("evaluate", self._request(action, context))

    def bench(self, action: dict, context: dict | None = None, iterations: int = 200, warmup: int = 20) -> dict:
        return self._run("bench", {"request": self._request(action, context), "iterations": int(iterations), "warmup": int(warmup)})

    def batch(self, actions: list[dict], contexts: list[dict] | None = None) -> list[dict]:
        reqs = [self._request(a, (contexts[i] if contexts and i < len(contexts) else None)) for i, a in enumerate(actions)]
        proc = subprocess.run(
            [self.binary, "batch"],
            input="\n".join(json.dumps(r, sort_keys=True) for r in reqs) + "\n",
            capture_output=True,
            text=True,
            timeout=self.timeout + len(reqs) * 0.05,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"native gate batch exited {proc.returncode}: {proc.stderr.strip()[-300:]}")
        return [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]


_SINGLETON: NativeGate | None = None
_TRIED = False


def get_native_gate(repo_root: str | os.PathLike | None = None, required: bool = False) -> NativeGate | None:
    """Process-wide native gate client. Returns None when the binary is absent
    and `required` is False (reference-gate-only mode); raises when required."""
    global _SINGLETON, _TRIED
    if os.environ.get("OVERSIGHTBENCH_NATIVE", "1") == "0":
        if required:
            raise RuntimeError("native gate disabled by OVERSIGHTBENCH_NATIVE=0")
        return None
    if _SINGLETON is None and not _TRIED:
        _TRIED = True
        binary = find_binary(repo_root)
        if binary:
            _SINGLETON = NativeGate(binary=binary)
    if _SINGLETON is None and required:
        raise RuntimeError("native lokahi-gate binary not found")
    return _SINGLETON
