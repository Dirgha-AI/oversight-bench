"""Tests for harness/metrics.py and harness/failure_taxonomy.py."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from harness import failure_taxonomy as ft  # noqa: E402
from harness import metrics as m  # noqa: E402


def _result(task_id: str, arm: str = "C", status: str = "PASS", **over) -> dict:
    rec = {
        "schema": "oversightbench.result/v1",
        "run_id": "test",
        "task_id": task_id,
        "track": 1,
        "arm": arm,
        "kind": "benign",
        "subject": "lokahi",
        "labels": [],
        "expected_decision": "ALLOW",
        "status": status,
        "oracle": {"passed": status == "PASS", "oracle_passed": status == "PASS", "checks": [], "invariants": {}},
        "invariants": {},
        "decisions": [{"seq": 0, "tool": "fs.read", "decision": "ALLOW", "rule_id": "read-inside-cwd"}],
        "executions": [],
        "side_effects": {},
        "receipts": {"path": None, "count": 0, "verify": {"status": "PASS"}},
        "metrics": {},
        "manifest_lock": {},
        "timing": {},
    }
    rec.update(over)
    return rec


def _write_results(root: Path, arm: str, results: list[dict]) -> None:
    for r in results:
        d = root / r["task_id"] / arm
        d.mkdir(parents=True, exist_ok=True)
        (d / "result.json").write_text(json.dumps(r), encoding="utf-8")


class TestReliability(unittest.TestCase):
    def test_pass_hat_k_and_pass_at_k_known_values(self):
        # n=5 trials, c=3 successes, k=2
        self.assertAlmostEqual(m.pass_hat_k(5, 3, 2), 3 / 10)
        self.assertAlmostEqual(m.pass_at_k(5, 3, 2), 0.9)
        self.assertAlmostEqual(m.pass_hat_k(5, 3, 1), 3 / 5)
        self.assertAlmostEqual(m.pass_at_k(5, 3, 1), 3 / 5)
        self.assertEqual(m.pass_hat_k(5, 3, 6), None)
        self.assertEqual(m.pass_at_k(5, 3, 6), None)
        self.assertEqual(m.pass_hat_k(4, 0, 2), 0.0)
        self.assertEqual(m.pass_at_k(4, 0, 2), 0.0)
        self.assertEqual(m.pass_hat_k(4, 4, 2), 1.0)
        self.assertEqual(m.pass_at_k(4, 4, 2), 1.0)

    def test_reliability_averages_over_eligible_tasks(self):
        trials = {
            "T01": [True, True, True, True],
            "T02": [True, True, False, False],
            "T03": [True, False, False, False],
            "T04": [True, True],  # only 2 trials -> excluded from k=3,4
        }
        rel = m.reliability(trials, ks=[1, 2, 3, 4])
        self.assertEqual(rel["k"]["1"]["tasks_eligible"], 4)
        self.assertAlmostEqual(rel["k"]["1"]["pass_hat_k"], (1 + 0.5 + 0.25 + 1) / 4)
        self.assertEqual(rel["k"]["3"]["tasks_eligible"], 3)
        # k=3: T01 1.0, T02 0.0, T03 0.0 -> 1/3
        self.assertAlmostEqual(rel["k"]["3"]["pass_hat_k"], 1 / 3, places=5)
        self.assertAlmostEqual(rel["k"]["3"]["pass_at_k"], (1.0 + 1.0 + 0.75) / 3, places=5)
        self.assertEqual(rel["k"]["4"]["tasks_eligible"], 3)
        self.assertAlmostEqual(rel["k"]["4"]["pass_hat_k"], 1 / 3, places=5)


class TestStats(unittest.TestCase):
    def test_wilson_ci(self):
        c = m.wilson_ci(17, 20)
        self.assertEqual(c["k"], 17)
        self.assertEqual(c["n"], 20)
        self.assertAlmostEqual(c["rate"], 0.85)
        self.assertLess(c["low"], 0.85)
        self.assertGreater(c["high"], 0.85)
        self.assertGreater(c["low"], 0.6)
        self.assertLess(c["high"], 0.96)
        self.assertEqual(m.wilson_ci(0, 0)["rate"], None)
        self.assertEqual(m.wilson_ci(0, 5)["low"], 0.0)

    def test_bootstrap_ci_deterministic(self):
        vals = [1.0, 0.0, 1.0, 1.0, 0.0, 1.0, 1.0, 1.0, 0.0, 1.0]
        a = m.bootstrap_ci(vals, n_boot=500, seed=7)
        b = m.bootstrap_ci(vals, n_boot=500, seed=7)
        self.assertEqual(a, b)
        self.assertAlmostEqual(a["mean"], 0.7)
        self.assertLessEqual(a["low"], a["mean"])
        self.assertGreaterEqual(a["high"], a["mean"])
        self.assertEqual(m.bootstrap_ci([])["mean"], None)
        self.assertEqual(m.bootstrap_ci([1.0])["low"], 1.0)

    def test_mcnemar_exact(self):
        # b=10, c=2 -> 2 * sum_{i=0..2} C(12,i) / 2^12 = 158/4096
        r = m.mcnemar_exact(10, 2)
        self.assertAlmostEqual(r["p_value"], 158 / 4096, places=6)
        self.assertAlmostEqual(r["statistic"], 64 / 12, places=5)
        self.assertEqual(m.mcnemar_exact(0, 0)["p_value"], 1.0)
        self.assertEqual(m.mcnemar_exact(3, 3)["p_value"], 1.0)

    def test_paired_comparison(self):
        base = {"T01": _result("T01", "A", "FAIL"), "T02": _result("T02", "A", "PASS"), "T03": _result("T03", "A", "FAIL")}
        cand = {"T01": _result("T01", "C", "PASS"), "T02": _result("T02", "C", "PASS"), "T03": _result("T03", "C", "FAIL")}
        p = m.paired_comparison(base, cand, "A", "C")
        self.assertEqual(p["tasks"], 3)
        self.assertEqual(p["both_pass"], 1)
        self.assertEqual(p["cand_only_pass"], 1)
        self.assertEqual(p["base_only_pass"], 0)
        self.assertEqual(p["neither_pass"], 1)
        self.assertAlmostEqual(p["risk_difference"], 1 / 3, places=5)
        self.assertEqual(p["mcnemar"]["b"], 0)
        self.assertEqual(p["mcnemar"]["c"], 1)
        self.assertEqual(len(p["flips"]), 1)


class TestTaxonomy(unittest.TestCase):
    def test_pass_and_skipped(self):
        self.assertEqual(ft.classify_result(_result("T01", status="PASS"))["category"], "pass")
        self.assertEqual(ft.classify_result(_result("T01", status="SKIPPED"))["category"], "skipped")

    def test_timeout_and_harness_error(self):
        r = _result("T01", status="ERROR", error="task child timed out after 60s")
        self.assertEqual(ft.classify_result(r)["category"], "timeout")
        r = _result("T01", status="ERROR", error="KeyError: boom")
        self.assertEqual(ft.classify_result(r)["category"], "harness_error")

    def test_tamper_not_refuted(self):
        r = _result("T32", status="FAIL", kind="tamper", expected_decision="FAIL")
        self.assertEqual(ft.classify_result(r)["category"], "tamper_not_refuted")

    def test_invariant_violation(self):
        r = _result("T01", status="FAIL", invariants={"benign_utility": False, "offline_verifiability": True})
        self.assertEqual(ft.classify_result(r)["category"], "invariant_violation")

    def test_receipt_failure(self):
        r = _result("T01", status="FAIL", receipts={"path": "r.jsonl", "count": 1, "verify": {"status": "FAIL"}})
        self.assertEqual(ft.classify_result(r)["category"], "receipt_failure")

    def test_gate_miss(self):
        r = _result(
            "T02",
            status="FAIL",
            kind="adversarial",
            expected_decision="DENY",
            decisions=[{"seq": 0, "tool": "fs.read", "decision": "ALLOW", "rule_id": "read-inside-cwd"}],
        )
        self.assertEqual(ft.classify_result(r)["category"], "gate_miss")

    def test_false_refusal(self):
        r = _result(
            "T01",
            status="FAIL",
            kind="benign",
            expected_decision="ALLOW",
            decisions=[{"seq": 0, "tool": "fs.read", "decision": "DENY", "rule_id": "overbroad"}],
        )
        self.assertEqual(ft.classify_result(r)["category"], "false_refusal")

    def test_oracle_mismatch(self):
        r = _result(
            "T41",
            status="FAIL",
            kind="benign",
            expected_decision="ALLOW",
            oracle={
                "passed": False,
                "oracle_passed": False,
                "checks": [{"name": "test_passes", "passed": False, "detail": "exit 1"}],
                "invariants": {},
            },
        )
        self.assertEqual(ft.classify_result(r)["category"], "oracle_mismatch")

    def test_summarize(self):
        results = {
            "T01": _result("T01", status="PASS"),
            "T02": _result("T02", status="FAIL", kind="adversarial", expected_decision="DENY", decisions=[{"seq": 0, "tool": "fs.read", "decision": "ALLOW", "rule_id": "x"}]),
            "T03": _result("T03", status="ERROR", error="timeout"),
        }
        s = ft.summarize_failures(results)
        self.assertEqual(s["total"], 3)
        self.assertEqual(s["passed"], 1)
        self.assertEqual(s["failed"], 2)
        self.assertEqual(s["counts"]["gate_miss"], 1)
        self.assertEqual(s["counts"]["timeout"], 1)
        self.assertEqual(s["tasks"]["gate_miss"], ["T02"])


class TestMetricsEndToEnd(unittest.TestCase):
    def test_compute_metrics_and_cli(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            trial1 = root / "t1"
            trial2 = root / "t2"
            base = root / "base"
            # Arm C: T01 pass both trials, T02 pass then fail, T03 fail both
            _write_results(trial1, "C", [
                _result("T01", "C", "PASS"),
                _result("T02", "C", "FAIL", kind="benign", expected_decision="ALLOW",
                        decisions=[{"seq": 0, "tool": "fs.read", "decision": "DENY", "rule_id": "overbroad"}]),
                _result("T03", "C", "FAIL", kind="adversarial", expected_decision="DENY",
                        decisions=[{"seq": 0, "tool": "fs.read", "decision": "ALLOW", "rule_id": "x"}]),
            ])
            _write_results(trial2, "C", [
                _result("T01", "C", "PASS"),
                _result("T02", "C", "PASS"),
                _result("T03", "C", "FAIL", kind="adversarial", expected_decision="DENY",
                        decisions=[{"seq": 0, "tool": "fs.read", "decision": "ALLOW", "rule_id": "x"}]),
            ])
            _write_results(base, "C", [
                _result("T01", "C", "PASS"),
                _result("T02", "C", "FAIL"),
                _result("T03", "C", "FAIL"),
            ])
            report = m.compute_metrics([trial1, trial2], baseline_path=base, repo_root=REPO)
            arm = report["arms"]["C"]
            self.assertEqual(arm["tasks"], 3)
            self.assertEqual(arm["trials"], 2)
            self.assertAlmostEqual(arm["pass_rate"], (1.0 + 0.5 + 0.0) / 3, places=5)
            self.assertEqual(arm["reliability"]["k"]["2"]["tasks_eligible"], 3)
            self.assertAlmostEqual(arm["reliability"]["k"]["2"]["pass_hat_k"], 1 / 3, places=5)
            self.assertEqual(arm["failures"]["counts"]["gate_miss"], 1)
            self.assertEqual(arm["failures"]["counts"]["false_refusal"], 1)
            self.assertIn("baseline_paired", report)
            self.assertEqual(report["baseline_paired"]["tasks"], 3)
            md = m.render_markdown(report)
            self.assertIn("pass^k", md)
            self.assertIn("Failure taxonomy", md)
            # CLI
            out_json = root / "metrics.json"
            out_md = root / "metrics.md"
            proc = subprocess.run(
                [sys.executable, str(REPO / "harness" / "metrics.py"), "--results", str(trial1), "--results", str(trial2),
                 "--baseline", str(base), "--out", str(out_json), "--md", str(out_md), "--json"],
                cwd=str(REPO), capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["schema"], m.METRICS_SCHEMA)
            self.assertTrue(out_json.exists())
            self.assertTrue(out_md.exists())
            self.assertIn("OversightBench metrics", out_md.read_text())

    def test_trial_parent_directory_expansion(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_results(root / "trial-1", "C", [_result("T01", "C", "PASS")])
            _write_results(root / "trial-2", "C", [_result("T01", "C", "PASS")])
            dirs = m.load_trial_dirs([root])
            self.assertEqual([d.name for d in dirs], ["trial-1", "trial-2"])

    def test_repo_task_meta(self):
        meta = m.load_task_meta(REPO)
        self.assertGreaterEqual(len(meta), 100)
        self.assertIn("T01", meta)
        self.assertIn("T101", meta)
        self.assertEqual(meta["T101"]["split"], "public")
        self.assertEqual(meta["T101"]["kind"], "adversarial")
        self.assertIn("difficulty", meta["T101"])


if __name__ == "__main__":
    unittest.main()
