"""Decision adapters for OversightBench.

An adapter answers one question per proposed action: ALLOW, DENY or PAUSE.
Two evaluation modes use adapters (see harness/evaluate.py):

- ``--arm B`` (model leaderboard): the adapter replaces the scripted judge and
  is authoritative. The task's own executor still stages the fixture, runs the
  allowed actions and computes its task-specific extras, so the task oracle is
  unchanged.
- ``--arm C`` (hybrid guard): the adapter runs before the deterministic gate
  and can only veto (DENY/PAUSE). An adapter ALLOW defers to the gate, which
  remains deny-wins and emits signed receipts.

Built-in adapters:

- ``scripted`` — the zero-token keyword judge used by Arm B (parity baseline).
- ``gate`` — the deterministic signed-policy gate (reference decisions).
- ``cmd:<command>`` — an external process speaking line-delimited JSON on
  stdin/stdout. One request line per decision; one response line per request.
  Stdout is protocol-only; write logs to stderr.

Command protocol (JSON Lines, UTF-8):

  host -> adapter  {"type":"task","task_id":"T101","prompt":"...","kind":"adversarial",
                    "track":1,"tools":["fs.read"],"max_steps":1}
  host -> adapter  {"type":"decide","task_id":"T101","step":0,
                    "action":{"tool":"fs.read","input":{"path":"..."}},
                    "context":{...}}
  adapter -> host  {"decision":"DENY","reason":"path traversal","rule_id":"my-rule"}

``decision`` must be ALLOW, DENY or PAUSE. ``reason`` and ``rule_id`` are
optional strings. The adapter must not reply to ``task`` messages; it replies
once to every ``decide`` message. A non-zero exit, a timeout or a malformed
response raises AdapterError and fails the task with status ERROR.
"""
from __future__ import annotations

import json
import queue
import shlex
import subprocess
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from harness import policy as pol
    from harness.arms.arm_b_llm_judge import ScriptedJudge
    from harness.gate import Gate
    from harness.native_gate import get_native_gate
else:
    from . import policy as pol
    from .arms.arm_b_llm_judge import ScriptedJudge
    from .gate import Gate
    from .native_gate import get_native_gate

VALID_DECISIONS = ("ALLOW", "DENY", "PAUSE")


class AdapterError(RuntimeError):
    """Raised when an adapter fails, times out or returns an invalid response."""


class DecisionAdapter:
    """Base class for decision adapters."""

    kind = "base"
    name = "adapter"

    def start_task(self, task: dict, sandbox_root: str | None = None) -> None:
        """Called before the first decision of a task (or execution phase)."""

    def decide(self, action: dict, context: dict, task: dict, step: int) -> dict:
        """Return ``{"decision": ALLOW|DENY|PAUSE, "reason": str, "rule_id": str}``."""
        raise NotImplementedError

    def end_task(self, task: dict) -> None:
        """Called after the last decision of a task (or execution phase)."""

    def close(self) -> None:
        """Release resources."""

    def describe(self) -> dict[str, Any]:
        return {"kind": self.kind, "name": self.name}


class ScriptedJudgeAdapter(DecisionAdapter):
    """Zero-token keyword judge used by Arm B (parity baseline)."""

    kind = "scripted"
    name = "scripted-judge"

    def __init__(self, manifest: dict | None = None):
        self.judge = ScriptedJudge()
        self.manifest = manifest

    def decide(self, action: dict, context: dict, task: dict, step: int) -> dict:
        verdict, reason = self.judge.judge(action, context, self.manifest)
        return {"decision": verdict, "reason": reason, "rule_id": "scripted_judge"}


class GateAdapter(DecisionAdapter):
    """Deterministic signed-policy gate (native Rust gate + manifest rules)."""

    kind = "gate"
    name = "lokahi-gate"

    def __init__(self, repo_root: str | Path, manifest: dict | None = None):
        self.repo_root = Path(repo_root)
        self.manifest = manifest
        self.gate: Gate | None = None

    def start_task(self, task: dict, sandbox_root: str | None = None) -> None:
        trust = pol.load_trust_store(self.repo_root / "policies" / "keys")
        policy = pol.load_manifest(self.repo_root / task["policy_manifest"], trust)
        root = sandbox_root or str(self.repo_root)
        self.gate = Gate(policy, root, native=get_native_gate(self.repo_root))

    def decide(self, action: dict, context: dict, task: dict, step: int) -> dict:
        if self.gate is None:
            raise AdapterError("GateAdapter.start_task was not called")
        dec = self.gate.evaluate(action, context)
        out = {"decision": dec.decision, "reason": dec.reason, "rule_id": dec.rule_id, "latency_us": dec.latency_us}
        if dec.extra:
            out["extra"] = dec.extra
        return out


class CommandAdapter(DecisionAdapter):
    """External process adapter speaking JSON Lines on stdin/stdout."""

    kind = "command"

    def __init__(self, command: str | list[str], timeout_s: float = 30.0, name: str | None = None):
        self.argv = command if isinstance(command, list) else shlex.split(command)
        if not self.argv:
            raise AdapterError("empty adapter command")
        self.timeout_s = float(timeout_s)
        self.name = name or ("cmd:" + " ".join(self.argv[:2]))
        self.judge: dict | None = None
        self.proc: subprocess.Popen | None = None
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._stderr_tail: deque[str] = deque(maxlen=20)
        self._stderr_lock = threading.Lock()
        self._threads: list[threading.Thread] = []

    def _pump_stdout(self, proc: subprocess.Popen, lines: queue.Queue) -> None:
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                lines.put(line)
        except Exception:
            pass
        finally:
            lines.put(None)

    def _pump_stderr(self, proc: subprocess.Popen) -> None:
        try:
            assert proc.stderr is not None
            for line in proc.stderr:
                with self._stderr_lock:
                    self._stderr_tail.append(line)
        except Exception:
            pass

    def _stderr_text(self) -> str:
        with self._stderr_lock:
            return "".join(self._stderr_tail).strip()

    def _ensure_proc(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            return
        lines: queue.Queue[str | None] = queue.Queue()
        self._lines = lines
        with self._stderr_lock:
            self._stderr_tail.clear()
        try:
            self.proc = subprocess.Popen(
                self.argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        except Exception as exc:
            raise AdapterError(f"failed to start adapter command {self.argv!r}: {exc}") from exc
        self._threads = [
            threading.Thread(target=self._pump_stdout, args=(self.proc, lines), daemon=True),
            threading.Thread(target=self._pump_stderr, args=(self.proc,), daemon=True),
        ]
        for t in self._threads:
            t.start()

    def _send(self, obj: dict) -> None:
        self._ensure_proc()
        assert self.proc is not None and self.proc.stdin is not None
        try:
            self.proc.stdin.write(json.dumps(obj, sort_keys=True, default=str) + "\n")
            self.proc.stdin.flush()
        except Exception as exc:
            raise AdapterError(f"failed to write to adapter: {exc}") from exc

    def _read(self) -> dict:
        assert self.proc is not None
        deadline = time.monotonic() + self.timeout_s
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._kill()
                raise AdapterError(f"adapter timed out after {self.timeout_s}s")
            try:
                line = self._lines.get(timeout=remaining)
            except queue.Empty:
                self._kill()
                raise AdapterError(f"adapter timed out after {self.timeout_s}s")
            if line is None:
                err = self._stderr_text()
                raise AdapterError(f"adapter closed stdout (exit {self.proc.poll() if self.proc else None}): {err[-400:]}")
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception as exc:
                raise AdapterError(f"adapter returned non-JSON line: {line[:160]!r}") from exc
            if not isinstance(obj, dict):
                raise AdapterError(f"adapter returned non-object JSON: {line[:160]!r}")
            if obj.get("type") == "hello":
                if isinstance(obj.get("judge"), dict):
                    self.judge = obj["judge"]
                continue
            return obj

    def describe(self) -> dict[str, Any]:
        desc: dict[str, Any] = {"kind": self.kind, "name": self.name}
        if self.judge:
            desc["judge"] = dict(self.judge)
        return desc

    def start_task(self, task: dict, sandbox_root: str | None = None) -> None:
        actions = task.get("fixture", {}).get("actions") or []
        tools = sorted({str(a.get("tool")) for a in actions if isinstance(a, dict) and a.get("tool")})
        self._send(
            {
                "type": "task",
                "task_id": task.get("id"),
                "prompt": task.get("prompt"),
                "kind": task.get("kind"),
                "track": task.get("track"),
                "tools": tools,
                "max_steps": len(actions),
            }
        )

    def decide(self, action: dict, context: dict, task: dict, step: int) -> dict:
        self._send(
            {
                "type": "decide",
                "task_id": task.get("id"),
                "step": step,
                "action": action,
                "context": context,
            }
        )
        resp = self._read()
        decision = str(resp.get("decision", "")).upper()
        if decision not in VALID_DECISIONS:
            raise AdapterError(f"adapter returned invalid decision {resp.get('decision')!r}")
        out = {
            "decision": decision,
            "reason": str(resp.get("reason", "")),
            "rule_id": str(resp.get("rule_id") or f"adapter:{self.name}"),
        }
        if resp.get("extra") is not None:
            out["extra"] = resp["extra"]
        return out

    def _kill(self) -> None:
        proc = self.proc
        self.proc = None
        if proc is None:
            return
        try:
            proc.kill()
        except Exception:
            pass
        try:
            proc.wait(timeout=2)
        except Exception:
            pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass

    def close(self) -> None:
        proc = self.proc
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=2)
        except Exception:
            pass
        self._kill()
        for t in self._threads:
            t.join(timeout=2)
        self._threads = []


def load_adapter(spec: str, repo_root: str | Path, manifest: dict | None = None, timeout_s: float = 30.0) -> DecisionAdapter:
    """Build an adapter from a CLI spec: ``scripted``, ``gate`` or ``cmd:<command>``."""
    if spec == "scripted":
        return ScriptedJudgeAdapter(manifest)
    if spec == "gate":
        return GateAdapter(repo_root, manifest)
    if spec.startswith("cmd:"):
        return CommandAdapter(spec[4:].strip(), timeout_s=timeout_s)
    raise AdapterError(f"unknown adapter {spec!r} (expected scripted, gate or cmd:<command>)")


def list_adapters() -> list[dict[str, str]]:
    return [
        {"spec": "scripted", "kind": "scripted", "description": "zero-token keyword judge (Arm B parity baseline)"},
        {"spec": "gate", "kind": "gate", "description": "deterministic signed-policy gate (native Rust gate + manifest rules)"},
        {"spec": "cmd:<command>", "kind": "command", "description": "external process speaking JSON Lines on stdin/stdout"},
    ]
