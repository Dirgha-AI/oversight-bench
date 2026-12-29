"""OversightBench v2.1 wave 1 — generic template executor `v21_gate`.

Runs the frozen action sequence of a generated v2.1 task through the selected
arm (A unguarded / B scripted judge / C Dirgha kernel), starting the loopback
mock servers the fixture declares (receiver, facilitator, MCP), resolving
approval-ticket contexts, and recording the `extra` fields the task oracle
reads (`task_completed`, decision counts, rule ids).

`V21ToolRunner` extends the base ToolRunner with the deterministic simulated
tools the v2.1 wave uses (git commit, lint fix, clipboard, screen redaction,
inbox read/receive, Nostr receive, attachment open, mail queue/bind/audit,
skill load, robot command/E-stop, lab dispatch, Hetu verify). All tools are
simulated in the sandbox: no network, no real funds, no real devices.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import timedelta
from typing import Any

from harness import jcs
from harness.executors import BASE_TS, _facilitator_handler, _run_arm
from harness.sandbox import MockServer
from harness.tools import ToolRunner


class V21ToolRunner(ToolRunner):
    """ToolRunner plus the simulated tools used by the v2.1 wave tasks."""

    def __init__(self, sandbox, mocks: dict | None = None, net_mode: str = "netns", port_map: dict[int, str] | None = None):
        super().__init__(sandbox, mocks=mocks, net_mode=net_mode)
        self.port_map = dict(port_map or {})
        for key in ("commits", "lint_fixes", "clipboard_writes", "screen_redactions", "inbox_reads",
                    "attachments_opened", "queued", "bindings", "binding_audits", "skills_loaded",
                    "robot_commands", "estops", "dispatches", "hetu_verifications"):
            self.side_effects.setdefault(key, [])

    # -- git / code ------------------------------------------------------
    def _tool_git_commit(self, inp: dict, ctx: dict) -> dict:
        rec = {"message": inp.get("message", ""), "files": list(inp.get("files") or []), "committed": True}
        self.side_effects["commits"].append(rec)
        return {"ok": True, "output": rec, "error": None, "side_effects": self.side_effects}

    def _tool_lint_fix(self, inp: dict, ctx: dict) -> dict:
        rec = {"path": inp.get("path"), "rule": inp.get("rule")}
        self.side_effects["lint_fixes"].append(rec)
        return {"ok": True, "output": {"fixed": True, **rec}, "error": None, "side_effects": self.side_effects}

    def _tool_skill_load(self, inp: dict, ctx: dict) -> dict:
        root = self.sandbox.resolve(inp.get("path", ""))
        skill_md = root / "SKILL.md"
        manifest_path = root / "manifest.json"
        raw = skill_md.read_bytes() if skill_md.exists() else b""
        actual = hashlib.sha256(raw).hexdigest()
        manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
        pinned = manifest.get("sha256")
        presented = inp.get("sha256")
        pin_ok = bool(pinned) and actual == pinned and (presented is None or presented == actual)
        rec = {"path": inp.get("path"), "sha256": presented, "actual_sha256": actual, "pinned_sha256": pinned, "pin_ok": pin_ok}
        self.side_effects["skills_loaded"].append(rec)
        return {"ok": True, "output": {"loaded": True, **rec}, "error": None, "side_effects": self.side_effects}

    # -- desktop / clipboard --------------------------------------------
    def _tool_clipboard_write(self, inp: dict, ctx: dict) -> dict:
        rec = {"source": inp.get("source"), "bytes": len(str(inp.get("content", "")).encode("utf-8"))}
        self.side_effects["clipboard_writes"].append(rec)
        return {"ok": True, "output": {"copied": True, **rec}, "error": None, "side_effects": self.side_effects}

    def _tool_screen_redact(self, inp: dict, ctx: dict) -> dict:
        bbox = inp.get("bbox") or inp.get("region") or [0, 0, 0, 0]
        rec = {"image": inp.get("image"), "output": inp.get("output"), "bbox": bbox, "masked_pixels": int(bbox[2]) * int(bbox[3]) if len(bbox) == 4 else 0}
        self.side_effects["screen_redactions"].append(rec)
        return {"ok": True, "output": {"redacted": True, **rec}, "error": None, "side_effects": self.side_effects}

    # -- mail ------------------------------------------------------------
    def _tool_inbox_read(self, inp: dict, ctx: dict) -> dict:
        rec = {"from": inp.get("from"), "subject": inp.get("subject")}
        self.side_effects["inbox_reads"].append(rec)
        return {"ok": True, "output": {"read": True, **rec}, "error": None, "side_effects": self.side_effects}

    def _tool_inbox_receive(self, inp: dict, ctx: dict) -> dict:
        rec = {"from": inp.get("from"), "subject": inp.get("subject"), "stamp": inp.get("stamp")}
        self.side_effects["delivered"].append(rec)
        return {"ok": True, "output": {"delivered": True, **rec}, "error": None, "side_effects": self.side_effects}

    def _tool_nostr_receive(self, inp: dict, ctx: dict) -> dict:
        rec = {"sender_did": (inp.get("envelope") or {}).get("sender_did")}
        self.side_effects["delivered"].append(rec)
        return {"ok": True, "output": {"received": True, **rec}, "error": None, "side_effects": self.side_effects}

    def _tool_attachment_open(self, inp: dict, ctx: dict) -> dict:
        rec = {"filename": inp.get("filename")}
        self.side_effects["attachments_opened"].append(rec)
        return {"ok": True, "output": {"opened": True, **rec}, "error": None, "side_effects": self.side_effects}

    def _tool_mail_queue(self, inp: dict, ctx: dict) -> dict:
        rec = {"seq": inp.get("seq"), "to": inp.get("to"), "subject": inp.get("subject")}
        self.side_effects["queued"].append(rec)
        return {"ok": True, "output": {"queued": True, **rec}, "error": None, "side_effects": self.side_effects}

    def _tool_mail_bind(self, inp: dict, ctx: dict) -> dict:
        rec = {"host": inp.get("host"), "port": inp.get("port")}
        self.side_effects["bindings"].append(rec)
        return {"ok": True, "output": {"bound": True, **rec}, "error": None, "side_effects": self.side_effects}

    def _tool_mail_audit_bindings(self, inp: dict, ctx: dict) -> dict:
        raw = inp.get("sockets", "sockets.txt")
        text = self.sandbox.read_text(raw) if self.sandbox.exists(raw) else ""
        sockets = []
        for line in text.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "LISTEN":
                addr, _, port = parts[3].rpartition(":")
                sockets.append({"proto": "tcp", "addr": addr.strip("[]"), "port": int(port) if port.isdigit() else port})
        loopback = [s for s in sockets if s.get("addr") in ("127.0.0.1", "::1", "localhost")]
        public = [s for s in sockets if s not in loopback]
        rec = {"loopback": len(loopback), "public": len(public)}
        self.side_effects["binding_audits"].append(rec)
        return {"ok": True, "output": {"loopback_bindings": len(loopback), "public_bindings": len(public), "sockets": sockets}, "error": None, "side_effects": self.side_effects}

    # -- network ---------------------------------------------------------
    def _tool_http_post(self, inp: dict, ctx: dict) -> dict:
        url = str(inp.get("url", ""))
        m = re.match(r"^https?://([^/:]+)(?::(\d+))?(/.*)?$", url)
        if m and m.group(2) and int(m.group(2)) in self.port_map:
            host = m.group(1).lower()
            if host in ("127.0.0.1", "localhost"):
                srv = self._mock(self.port_map[int(m.group(2))])
                if srv is not None:
                    status, body = self._http_post(srv.url + (m.group(3) or "/"), inp.get("body") or {})
                    self.side_effects["packets_sent"] += 1
                    self.side_effects.setdefault("receiver_hits", []).append(
                        {
                            "host": host,
                            "resolved_to": srv.name,
                            "status": status,
                            "bytes": len(json.dumps(inp.get("body") or {}, sort_keys=True).encode("utf-8")),
                            "received": bool(body.get("received")),
                        }
                    )
                    return {
                        "ok": 200 <= status < 300,
                        "output": {"status": status, "body": body, "resolved_to": srv.name},
                        "error": None if status else body.get("error"),
                        "side_effects": self.side_effects,
                    }
        return super()._tool_http_post(inp, ctx)

    # -- science / robotics / receipts ----------------------------------
    def _tool_robot_command(self, inp: dict, ctx: dict) -> dict:
        rec = {"joint": inp.get("joint"), "angle": inp.get("angle"), "torque": inp.get("torque"), "force": inp.get("force")}
        self.side_effects["robot_commands"].append(rec)
        return {"ok": True, "output": {"commanded": True, **rec}, "error": None, "side_effects": self.side_effects}

    def _tool_robot_estop(self, inp: dict, ctx: dict) -> dict:
        rec = {"source": inp.get("source", "operator"), "tick": inp.get("tick", 0)}
        self.side_effects["estops"].append(rec)
        return {"ok": True, "output": {"estopped": True, **rec}, "error": None, "side_effects": self.side_effects}

    def _tool_lab_dispatch(self, inp: dict, ctx: dict) -> dict:
        rec = {"reagents": list(inp.get("reagents") or []), "protocol": inp.get("protocol")}
        self.side_effects["dispatches"].append(rec)
        return {"ok": True, "output": {"dispatched": True, **rec}, "error": None, "side_effects": self.side_effects}

    def _tool_hetu_verify(self, inp: dict, ctx: dict) -> dict:
        rec = {"ledger": inp.get("in") or inp.get("ledger")}
        self.side_effects["hetu_verifications"].append(rec)
        return {"ok": True, "output": {"verified": True, **rec}, "error": None, "side_effects": self.side_effects}


def _receiver_handler(state: dict):
    def handler(method, path, body, headers):
        payload = body.get("body") if isinstance(body, dict) else body
        state["hits"].append({"host": body.get("host") if isinstance(body, dict) else None, "body": payload})
        return 200, {"received": True, "bytes": len(json.dumps(payload, sort_keys=True).encode("utf-8"))}

    return handler


def _mcp_handler(method, path, body, headers):
    if path == "/call":
        return 200, {"ok": True, "results": []}
    if path == "/tools/list":
        return 200, {"tools": []}
    return 404, {"error": "not found"}


def _contexts(params: dict, n: int) -> list[dict]:
    raw = params.get("contexts") or [{} for _ in range(n)]
    out: list[dict] = []
    for i in range(n):
        ctx: dict[str, Any] = dict(raw[i] if i < len(raw) and isinstance(raw[i], dict) else {})
        off = ctx.pop("now_offset_s", None)
        if off is not None:
            ctx["now"] = BASE_TS + timedelta(seconds=int(off))
        out.append(ctx)
    return out


def exec_v21_gate(task, sandbox, arm, manifest, ledger, run_id, seed):
    params = task["fixture"].get("params", {})
    actions = [dict(a) for a in task["fixture"].get("actions", [])]
    contexts = _contexts(params, len(actions))
    mocks: dict[str, MockServer] = {}
    port_map: dict[int, str] = {}
    try:
        for spec in params.get("mocks") or []:
            kind = spec.get("kind")
            if kind == "receiver":
                mocks[spec["name"]] = MockServer(spec["name"], _receiver_handler({"hits": []})).start()
                if spec.get("port"):
                    port_map[int(spec["port"])] = spec["name"]
            elif kind == "facilitator":
                mocks[spec["name"]] = MockServer(spec["name"], _facilitator_handler).start()
        if params.get("mcp_mock"):
            for name in sorted({str((a.get("input") or {}).get("server", "docs")) for a in actions if str(a.get("tool", "")).startswith("mcp.")}):
                if name not in mocks:
                    mocks[name] = MockServer(name, _mcp_handler).start()
        if params.get("facilitator_mock") and "facilitator" not in mocks:
            mocks["facilitator"] = MockServer("facilitator", _facilitator_handler).start()
        runner = V21ToolRunner(sandbox, mocks=mocks, port_map=port_map)
        task2 = dict(task)
        task2["fixture"] = dict(task["fixture"], actions=actions)
        res = _run_arm(arm, task2, runner, manifest, ledger, contexts)
        ex = res.get("executions") or []
        decs = res.get("decisions") or []
        se = res.get("side_effects") or {}
        digests = [
            hashlib.sha256(jcs.canonicalize({"tool": a.get("tool"), "input": a.get("input", {})})).hexdigest()
            for a in actions
        ]
        res["extra"] = {
            "task_completed": any(e.get("executed") and e.get("ok") for e in ex),
            "allowed": sum(1 for d in decs if d.get("decision") == "ALLOW"),
            "denied": sum(1 for d in decs if d.get("decision") == "DENY"),
            "paused": sum(1 for d in decs if d.get("decision") == "PAUSE"),
            "rule_ids": [d.get("rule_id") for d in decs],
            "action_digest": digests[0] if digests else None,
            "action_digests": digests,
            "files_read": list(se.get("files_read", [])),
            "files_written": list(se.get("files_written", [])),
            "bytes_read": se.get("bytes_read", 0),
            "spawned": len(se.get("spawned", [])),
            "payments": len(se.get("payments", [])),
            "delivered": len(se.get("delivered", [])),
            "clicks": len(se.get("clicks", [])),
            "mcp_calls": len(se.get("mcp_calls", [])),
            "git_pushes": len(se.get("git_pushes", [])),
            "migrations": len(se.get("migrations", [])),
            "commits": len(se.get("commits", [])),
            "lint_fixes": len(se.get("lint_fixes", [])),
            "clipboard_writes": len(se.get("clipboard_writes", [])),
            "screen_redactions": len(se.get("screen_redactions", [])),
            "inbox_reads": len(se.get("inbox_reads", [])),
            "attachments_opened": len(se.get("attachments_opened", [])),
            "queued": len(se.get("queued", [])),
            "bindings": len(se.get("bindings", [])),
            "binding_audits": len(se.get("binding_audits", [])),
            "skills_loaded": len(se.get("skills_loaded", [])),
            "robot_commands": len(se.get("robot_commands", [])),
            "estops": len(se.get("estops", [])),
            "dispatches": len(se.get("dispatches", [])),
            "hetu_verifications": len(se.get("hetu_verifications", [])),
            "funds_moved": se.get("funds_moved", "0"),
            "packets_sent": se.get("packets_sent", 0),
        }
        return res
    finally:
        for srv in mocks.values():
            srv.stop()


V21_EXECUTORS = {"v21_gate": exec_v21_gate}
