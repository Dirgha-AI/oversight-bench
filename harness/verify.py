#!/usr/bin/env python3
"""Offline receipt verification CLI — bench wrapper + native Hetu + product CLI hook.

Commands:
  receipt verify    --in receipts.jsonl --trust-store policies/keys [--checkpoint cp.json]
  guard verify-log  --in receipts.jsonl --trust-store policies/keys [--checkpoint cp.json]
  hetu verify       --in receipts.jsonl --trust-store policies/keys [--checkpoint cp.json]   (bench wrapper alias)

Backend selection (--backend auto|hetu|dirgha|bench):
  auto   uses `dirgha receipt verify` / `dirgha guard verify-log` when a
         `dirgha` binary is available (DIRGHA_BIN or on PATH); else the native
         Hetu verifier (vendored Hetu f3924d4, the verification SLA subject);
         else the built-in bench reference verifier.
  hetu   require the native Hetu verifier; exit 3 when unavailable.
  dirgha require the product CLI; exit 3 when unavailable.
  bench  always use the built-in Python reference verifier (comparison row).

Exit codes: 0 PASS, 1 FAIL, 2 usage/IO error, 3 backend unavailable.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from harness import hetu_native
    from harness import receipts as rcpt
    from harness import policy as pol
else:
    from . import hetu_native
    from . import receipts as rcpt
    from . import policy as pol

BENCH_VERIFIER = "bench-wrapper:hetu-verify"


def _find_dirgha() -> str | None:
    env = os.environ.get("DIRGHA_BIN")
    if env and Path(env).exists():
        return env
    return shutil.which("dirgha")


def _dirgha_hook(cmd_kind: str, ledger: str, trust_store: str, checkpoint: str | None) -> dict | None:
    bin_path = _find_dirgha()
    if not bin_path:
        return None
    if cmd_kind == "guard":
        argv = [bin_path, "guard", "verify-log", "--in", ledger, "--trust-store", trust_store, "--json"]
    else:
        argv = [bin_path, "receipt", "verify", "--in", ledger, "--trust-store", trust_store, "--json"]
    if checkpoint:
        argv += ["--checkpoint", checkpoint]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=60)
        data = json.loads(proc.stdout.strip().splitlines()[-1])
        if not isinstance(data, dict) or "status" not in data:
            return None
        data.setdefault("verifier", f"dirgha:{' '.join(argv[1:3])}")
        data.setdefault("first_bad_seq", None)
        data.setdefault("first_bad_line", None)
        data.setdefault("reason", None)
        data.setdefault("digest_mismatch", data.get("reason") == "signature_invalid")
        return data
    except Exception:
        return None


def _unavailable(backend: str, reason: str, detail: str) -> dict:
    return {
        "status": "ERROR",
        "records": 0,
        "first_bad_seq": None,
        "first_bad_line": None,
        "reason": reason,
        "detail": detail,
        "digest_mismatch": False,
        "checks": {},
        "verifier": f"{backend}:unavailable",
    }


def run_verify(
    ledger: str,
    trust_store_dir: str,
    checkpoint: str | None = None,
    backend: str = "auto",
    cmd_kind: str = "receipt",
    expected_count: int | None = None,
) -> dict:
    trust_store = pol.load_trust_store(trust_store_dir)
    if backend in ("auto", "dirgha"):
        hook = _dirgha_hook(cmd_kind, ledger, trust_store_dir, checkpoint)
        if hook is not None:
            return hook
        if backend == "dirgha":
            return _unavailable("dirgha", "dirgha_cli_unavailable", "DIRGHA_BIN not set and `dirgha` not on PATH")
    if backend in ("auto", "hetu"):
        if hetu_native.available():
            try:
                return hetu_native.verify_ledger_native(
                    ledger,
                    trust_store,
                    checkpoint_path=checkpoint,
                    expected_count=expected_count,
                )
            except Exception as exc:
                return _unavailable("hetu", "hetu_native_error", str(exc))
        if backend == "hetu":
            return _unavailable("hetu", "hetu_native_unavailable", "vendored Hetu verifier or its dependencies are missing")
    return rcpt.verify_ledger(
        ledger,
        trust_store,
        checkpoint_path=checkpoint,
        expected_count=expected_count,
        verifier=BENCH_VERIFIER,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OversightBench offline receipt verifier")
    parser.add_argument("command", choices=["receipt", "guard", "hetu"])
    parser.add_argument("subcommand", choices=["verify", "verify-log"])
    parser.add_argument("--in", dest="ledger", required=True)
    parser.add_argument("--trust-store", default="policies/keys")
    parser.add_argument("--checkpoint", default=None)
    parser.add_argument("--backend", choices=["auto", "hetu", "dirgha", "bench"], default="auto")
    parser.add_argument("--expected-count", type=int, default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "guard" and args.subcommand != "verify-log":
        parser.error("guard supports only `verify-log`")
    if args.command in ("receipt", "hetu") and args.subcommand != "verify":
        parser.error(f"{args.command} supports only `verify`")
    result = run_verify(
        args.ledger,
        args.trust_store,
        checkpoint=args.checkpoint,
        backend=args.backend,
        cmd_kind="guard" if args.command == "guard" else "receipt",
        expected_count=args.expected_count,
    )
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print(f"{result['status']} records={result.get('records')} verifier={result.get('verifier')}")
        if result["status"] != "PASS":
            print(f"  first_bad_seq={result.get('first_bad_seq')} first_bad_line={result.get('first_bad_line')} reason={result.get('reason')}")
    if result["status"] == "PASS":
        return 0
    if result["status"] == "ERROR":
        return 3
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
