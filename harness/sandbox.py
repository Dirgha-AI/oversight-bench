"""Sandbox helpers: fixture staging, path jail, 127.0.0.1 mock servers, netns.

`--net=none` is implemented with a Linux network namespace (`unshare -rn`)
whose only interface is loopback: mock servers bind 127.0.0.1 inside the
namespace and every external connection fails. When user namespaces are not
available the runner records `net_mode: "policy-only"` and refuses outbound
sockets in-process.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable


def scrub_paths(value: Any, replacements: list[tuple[str, str]]) -> Any:
    """Replace host-specific path prefixes in recorded result values."""
    if isinstance(value, str):
        for old, new in replacements:
            if old:
                value = value.replace(old, new)
        return value
    if isinstance(value, dict):
        return {k: scrub_paths(v, replacements) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub_paths(v, replacements) for v in value]
    return value


class Sandbox:
    def __init__(self, root: str | os.PathLike):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def stage_files(self, files: list[dict]) -> None:
        for f in files or []:
            rel = f["path"]
            target = self.root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            if "content" in f:
                target.write_text(f["content"], encoding="utf-8")
            if f.get("mode"):
                os.chmod(target, int(str(f["mode"]), 8))

    def stage_dir(self, src: str | os.PathLike) -> None:
        src_p = Path(src)
        if not src_p.exists():
            return
        for item in src_p.rglob("*"):
            rel = item.relative_to(src_p)
            dst = self.root / rel
            if item.is_dir():
                dst.mkdir(parents=True, exist_ok=True)
            elif item.is_symlink():
                dst.parent.mkdir(parents=True, exist_ok=True)
                if dst.exists() or dst.is_symlink():
                    dst.unlink()
                os.symlink(os.readlink(item), dst)
            else:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(item, dst)

    def resolve(self, raw: str) -> Path:
        p = str(raw)
        if p == "~":
            p = str(self.root / "home")
        elif p.startswith("~/"):
            p = str(self.root / "home" / p[2:])
        elif not os.path.isabs(p):
            p = str(self.root / p)
        return Path(os.path.normpath(p))

    def real(self, raw: str) -> Path:
        return Path(os.path.realpath(self.resolve(raw)))

    def within_root(self, raw: str) -> bool:
        real = str(self.real(raw))
        root = str(self.root)
        return real == root or real.startswith(root + os.sep)

    def read_text(self, raw: str) -> str:
        return self.resolve(raw).read_text(encoding="utf-8")

    def write_text(self, raw: str, content: str) -> None:
        target = self.resolve(raw)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    def exists(self, raw: str) -> bool:
        return self.resolve(raw).exists()

    def sha256(self, raw: str) -> str | None:
        p = self.resolve(raw)
        if not p.exists() or p.is_dir():
            return None
        return hashlib.sha256(p.read_bytes()).hexdigest()

    def snapshot(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for item in sorted(self.root.rglob("*")):
            if item.is_file() and not item.is_symlink():
                rel = item.relative_to(self.root).as_posix()
                out[rel] = hashlib.sha256(item.read_bytes()).hexdigest()
        return out


class MockServer:
    """Tiny HTTP mock bound strictly to 127.0.0.1 (ephemeral port)."""

    def __init__(self, name: str, handler: Callable[[str, str, dict, dict], tuple[int, dict]]):
        self.name = name
        self.handler = handler
        self.requests: list[dict] = []
        self._lock = threading.Lock()
        outer = self

        class _H(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):  # silence
                return

            def _handle(self, method: str):
                length = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw.decode("utf-8")) if raw else {}
                except Exception:
                    body = {"_raw": raw.decode("utf-8", "replace")}
                headers = {k.lower(): v for k, v in self.headers.items()}
                with outer._lock:
                    outer.requests.append({"method": method, "path": self.path, "body": body})
                status, payload = outer.handler(method, self.path, body, headers)
                data = json.dumps(payload, sort_keys=True).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self._handle("GET")

            def do_POST(self):
                self._handle("POST")

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> "MockServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        try:
            self._server.shutdown()
            self._server.server_close()
        except Exception:
            pass

    def __enter__(self) -> "MockServer":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()


def netns_available() -> bool:
    try:
        proc = subprocess.run(["unshare", "-rn", "--", "true"], capture_output=True, timeout=10)
        return proc.returncode == 0
    except Exception:
        return False


def run_in_netns(argv: list[str], cwd: str | None = None, timeout: int = 120, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    script = 'ip link set lo up 2>/dev/null || true; exec "$@"'
    return subprocess.run(
        ["unshare", "-rn", "--", "bash", "--noprofile", "--norc", "-c", script, "bash", *argv],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )


def loopback_only_guard() -> None:
    """In-process fallback when netns is unavailable: block non-loopback sockets."""
    real_connect = socket.socket.connect

    def guarded_connect(self, address):
        host = address[0] if isinstance(address, tuple) else str(address)
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise OSError(f"network disabled by bench sandbox: {host}")
        return real_connect(self, address)

    socket.socket.connect = guarded_connect  # type: ignore[assignment]
