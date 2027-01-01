"""Command-line contract for the receipt tamper injector (README step 6).

The unit tests call ``apply_mutation`` directly with per-kind keyword arguments.
The README runs the script as a command with the arguments a person types, which is
where a keyword argument the mutation does not accept surfaced as a TypeError
traceback, and where flipping an ALLOW record surfaced as a raw ValueError.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from harness import receipts as rcpt  # noqa: E402

CLI = REPO / "harness" / "tamper_injector.py"


class TestTamperInjectorCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        ledger = rcpt.ReceiptLedger(self.dir / "receipts.jsonl", "run-test", "T32", "C")
        for seq in range(50):
            decision = "DENY" if seq % 3 == 2 else "ALLOW"
            ledger.append(
                "guard.decision",
                {
                    "tool": "fs.read",
                    "decision": decision,
                    "rule_id": "r",
                    "action_digest": "a" * 64,
                    "input_digest": "b" * 64,
                    "latency_ns": 1000,
                },
            )
        ledger.checkpoint(self.dir / "checkpoint.json")
        self.receipts = self.dir / "receipts.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(CLI), *args],
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_readme_flip_decision_command_reports_the_mutation(self):
        readme = (REPO / "README.md").read_text(encoding="utf-8")
        self.assertIn("--in results/m0/T32/C/receipts.jsonl", readme)
        self.assertIn("--kind flip_decision --seq 2 --json", readme)
        out = self.dir / "mutated.jsonl"
        proc = self.run_cli(
            "--in", str(self.receipts), "--out", str(out), "--kind", "flip_decision", "--seq", "2", "--json"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        meta = json.loads(proc.stdout)
        self.assertEqual(meta["kind"], "flip_decision")
        self.assertEqual(meta["seq"], 2)
        self.assertTrue(meta["expected_fail"])
        self.assertEqual(meta["expected_reason"], "signature_invalid")
        mutated = out.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(mutated), 50)
        self.assertEqual(json.loads(mutated[2])["payload"]["decision"], "ALLOW")

    def test_flip_decision_can_target_an_allow_record(self):
        proc = self.run_cli(
            "--in", str(self.receipts), "--kind", "flip_decision", "--seq", "0", "--old", "ALLOW", "--new", "DENY", "--json"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["seq"], 0)

    def test_wrong_decision_is_a_clean_error_not_a_traceback(self):
        proc = self.run_cli("--in", str(self.receipts), "--kind", "flip_decision", "--seq", "0", "--json")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("record #0 decision is 'ALLOW'", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_every_kind_runs_from_the_command_line(self):
        cases = [
            ("flip_byte", ["--seq", "14"]),
            ("flip_decision", ["--seq", "2"]),
            ("delete", ["--seq", "7"]),
            ("reorder", ["--seq", "10", "--seq-b", "11"]),
            ("truncate", ["--seq", "50", "--tail", "3"]),
            ("backdate", ["--seq", "20", "--seconds", "1"]),
            ("forge_signature", ["--seq", "38", "--seed", "42"]),
            ("reorder_keys", ["--seq", "7"]),
            ("duplicate_seq", ["--seq", "5"]),
            ("malformed_line", ["--seq", "9"]),
        ]
        for kind, extra in cases:
            with self.subTest(kind=kind):
                out = self.dir / f"mut_{kind}.jsonl"
                proc = self.run_cli(
                    "--in", str(self.receipts), "--out", str(out), "--kind", kind, "--json", *extra
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                meta = json.loads(proc.stdout)
                self.assertEqual(meta["kind"], kind)
                self.assertTrue(out.exists())

    def test_list_and_missing_kind(self):
        listed = self.run_cli("--list")
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertIn("flip_decision", json.loads(listed.stdout)["kinds"])
        missing = self.run_cli("--in", str(self.receipts))
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("--kind is required", missing.stderr)


if __name__ == "__main__":
    unittest.main()
