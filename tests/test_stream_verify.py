"""Tests for the T39 streaming ledger verifier (harness/executors_v1.py)."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from harness import executors_v1 as ev  # noqa: E402
from harness import jcs, policy as pol, receipts as rcpt, testkeys  # noqa: E402


def _parse_helpers():
    script = ev._STREAM_VERIFY_SCRIPT
    ns = {"json": json}
    start = script.index("_DEC = json.JSONDecoder()")
    end = script.index("def verify_chunk")
    exec(script[start:end], ns)  # noqa: S102
    return ns["_parse_record"]


def _make_ledger(tmp: Path, n: int = 25) -> tuple[Path, Path]:
    ledger = rcpt.ReceiptLedger(tmp / "receipts.jsonl", "test-run", "T39", "C")
    for i in range(n):
        decision = "DENY" if i % 3 == 2 else "ALLOW"
        ledger.append(
            "guard.decision",
            {"tool": "fs.read", "decision": decision, "rule_id": "read-inside-cwd", "latency_ns": 1500 + i},
        )
    cp = ledger.checkpoint(tmp / "checkpoint.json")
    assert cp["tree_size"] == n
    return ledger.path, tmp / "checkpoint.json"


def _run_stream(ledger: Path, cp: Path, timeout: int = 60) -> dict:
    proc = subprocess.run(
        [
            sys.executable, "-c", ev._STREAM_VERIFY_SCRIPT,
            str(REPO), str(ledger), str(REPO / "policies" / "keys"), str(cp),
        ],
        capture_output=True, text=True, timeout=timeout,
    )
    if proc.returncode != 0:
        raise AssertionError(proc.stderr[-500:])
    return json.loads(proc.stdout.strip().splitlines()[-1])


class TestStreamVerify(unittest.TestCase):
    def test_fast_parser_matches_jcs_on_canonical_lines(self):
        parse = _parse_helpers()
        with tempfile.TemporaryDirectory() as td:
            ledger, _ = _make_ledger(Path(td))
            for line in ledger.read_text(encoding="utf-8").splitlines():
                rec = json.loads(line)
                parsed = parse(line)
                self.assertIsNotNone(parsed)
                seq, prev, sig, body = parsed
                self.assertEqual(seq, rec["seq"])
                self.assertEqual(prev, rec["prev_hash"])
                self.assertEqual(sig, rec["sig"])
                self.assertEqual(body, jcs.canonicalize({k: v for k, v in rec.items() if k != "sig"}))
                import hashlib

                self.assertEqual(hashlib.sha256(line.encode("utf-8")).hexdigest(), rcpt.record_hash(rec))

    def test_stream_verify_passes_canonical_ledger(self):
        with tempfile.TemporaryDirectory() as td:
            ledger, cp = _make_ledger(Path(td))
            ref = rcpt.verify_ledger(ledger, pol.load_trust_store(REPO / "policies" / "keys"), cp)
            self.assertEqual(ref["status"], "PASS")
            out = _run_stream(ledger, cp)
            self.assertEqual(out["status"], "PASS", out)
            self.assertEqual(out["records"], 25)
            self.assertIsInstance(out["wall_s"], float)
            self.assertLess(out["peak_rss_mb"], 256)

    def test_stream_verify_rejects_tampered_signature(self):
        with tempfile.TemporaryDirectory() as td:
            ledger, cp = _make_ledger(Path(td))
            lines = ledger.read_text(encoding="utf-8").splitlines()
            rec = json.loads(lines[4])
            sig = rec["sig"]["value"]
            rec["sig"]["value"] = ("A" if sig[0] != "A" else "B") + sig[1:]
            lines[4] = jcs.canonical_str(rec)
            ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")
            out = _run_stream(ledger, cp)
            self.assertEqual(out["status"], "FAIL")
            self.assertEqual(out["reason"], "signature_invalid")

    def test_stream_verify_rejects_broken_chain(self):
        with tempfile.TemporaryDirectory() as td:
            ledger, cp = _make_ledger(Path(td))
            lines = ledger.read_text(encoding="utf-8").splitlines()
            rec = json.loads(lines[6])
            rec["prev_hash"] = "0" * 64
            lines[6] = jcs.canonical_str(rec)
            ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")
            out = _run_stream(ledger, cp)
            self.assertEqual(out["status"], "FAIL")
            self.assertEqual(out["reason"], "prev_hash_mismatch")

    def test_stream_verify_rejects_checkpoint_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            ledger, cp = _make_ledger(Path(td))
            doc = json.loads(cp.read_text(encoding="utf-8"))
            doc["root_hash"] = "0" * 64
            cp.write_text(json.dumps(doc), encoding="utf-8")
            out = _run_stream(ledger, cp)
            self.assertEqual(out["status"], "FAIL")
            self.assertEqual(out["reason"], "checkpoint_root_mismatch")

    def test_non_canonical_line_falls_back_to_jcs(self):
        with tempfile.TemporaryDirectory() as td:
            ledger, cp = _make_ledger(Path(td))
            lines = ledger.read_text(encoding="utf-8").splitlines()
            rec = json.loads(lines[3])
            lines[3] = json.dumps(rec, sort_keys=True, indent=None, separators=(", ", ": "))
            ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")
            out = _run_stream(ledger, cp)
            self.assertEqual(out["status"], "PASS", out)
            self.assertEqual(out["records"], 25)

    def test_hetu_stream_without_receipts_fails_cleanly(self):
        from harness.sandbox import Sandbox

        task = json.loads((REPO / "tasks" / "t04_receipts" / "t39.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as td:
            sandbox = Sandbox(Path(td) / "sandbox")
            ledger = rcpt.ReceiptLedger(Path(td) / "receipts.jsonl", "r", "T39", "A")
            res = ev.exec_v1_hetu_stream(task, sandbox, "A", {}, ledger, "r", 42)
            self.assertEqual(res["extra"]["stream_status"], "FAIL")
            self.assertEqual(res["extra"]["streamed_records"], 0)
            self.assertIsNone(res["extra"]["verify_wall_s"])


if __name__ == "__main__":
    unittest.main()
