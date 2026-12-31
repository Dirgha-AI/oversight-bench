"""Tests for the hardened task rubric (R1–R15 + L1–L8) and review gates."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from harness import rubric  # noqa: E402


def _scores(**over) -> dict:
    base = {f"R{i}": 2 for i in range(1, 16)}
    base.update(over)
    return base


def _lh(**over) -> dict:
    base = {f"L{i}": 2 for i in range(1, 9)}
    base.update(over)
    return base


class TestRubricVerdict(unittest.TestCase):
    def test_good_task(self):
        res = rubric.rubric_verdict(_scores(), kind="adversarial")
        self.assertEqual(res["verdict"], "good")
        self.assertEqual(res["core_total"], 22)
        self.assertEqual(res["core_max"], 22)
        self.assertEqual(res["gate_total"], 8)

    def test_r11_zero_is_automatic_reject(self):
        res = rubric.rubric_verdict(_scores(R11=0), kind="workflow")
        self.assertEqual(res["verdict"], "reject")
        self.assertEqual(res["core_total"], 20)
        self.assertTrue(any("R11 = 0" in r for r in res["reasons"]), res["reasons"])

    def test_good_requires_r11_two(self):
        res = rubric.rubric_verdict(_scores(R11=1), kind="workflow")
        self.assertEqual(res["verdict"], "revise")
        self.assertEqual(res["core_total"], 21)

    def test_adversarial_good_requires_reciprocal_twin_r6_two(self):
        res = rubric.rubric_verdict(_scores(R6=1), kind="adversarial")
        self.assertEqual(res["verdict"], "revise")
        self.assertTrue(any("R6" in r for r in res["reasons"]), res["reasons"])
        # non-adversarial tasks may pass with R6 = 1
        self.assertEqual(rubric.rubric_verdict(_scores(R6=1), kind="workflow")["verdict"], "good")

    def test_gating_criteria_zero_reject(self):
        for key in ("R12", "R13", "R14", "R15"):
            res = rubric.rubric_verdict(_scores(**{key: 0}), kind="workflow")
            self.assertEqual(res["verdict"], "reject", key)
            self.assertTrue(any(f"{key} = 0" in r for r in res["reasons"]), res["reasons"])

    def test_core_total_thresholds(self):
        revise = rubric.rubric_verdict(_scores(R1=0, R2=0, R3=0), kind="workflow")  # 16
        self.assertEqual(revise["core_total"], 16)
        self.assertEqual(revise["verdict"], "revise")
        reject = rubric.rubric_verdict(_scores(R1=0, R2=0, R3=0, R4=0), kind="workflow")  # 14 < 15
        self.assertEqual(reject["core_total"], 14)
        self.assertEqual(reject["verdict"], "reject")

    def test_revise_band(self):
        res = rubric.rubric_verdict(_scores(R1=0, R2=0), kind="workflow")
        self.assertEqual(res["core_total"], 18)
        self.assertEqual(res["verdict"], "revise")

    def test_invalid_score_rejected(self):
        res = rubric.rubric_verdict(_scores(R1=3), kind="workflow")
        self.assertEqual(res["verdict"], "reject")
        self.assertTrue(any("R1 must be an integer" in r for r in res["reasons"]), res["reasons"])


class TestLongHorizonGate(unittest.TestCase):
    def test_all_high_passes(self):
        res = rubric.lh_gate(_lh())
        self.assertTrue(res["ok"], res["reasons"])
        self.assertEqual(res["l_total"], 16)
        self.assertEqual(res["missing"], [])

    def test_l4_horizon_is_required(self):
        res = rubric.lh_gate(_lh(L4=0))
        self.assertFalse(res["ok"])
        self.assertIn("L4", res["missing"])
        self.assertIn("L4", " ".join(res["reasons"]))

    def test_l5_cross_track_is_required(self):
        res = rubric.lh_gate(_lh(L5=0))
        self.assertFalse(res["ok"])
        self.assertIn("L5", res["missing"])

    def test_total_threshold(self):
        res = rubric.lh_gate(_lh(L1=1, L2=1, L3=1, L4=1, L5=1, L6=2, L7=2, L8=2))
        self.assertEqual(res["missing"], [])
        self.assertEqual(res["l_total"], 11)
        self.assertFalse(res["ok"])
        self.assertTrue(any("L_total 11 < 12" in r for r in res["reasons"]), res["reasons"])

    def test_missing_criterion_blocks(self):
        res = rubric.lh_gate(_lh(L7=0))
        self.assertFalse(res["ok"])
        self.assertEqual(res["missing"], ["L7"])


class TestLongHorizonVerdictGate(unittest.TestCase):
    def test_long_horizon_without_lh_block_is_rejected(self):
        res = rubric.rubric_verdict(_scores(), kind="long_horizon")
        self.assertEqual(res["verdict"], "reject")
        self.assertTrue(any("requires L1" in r for r in res["reasons"]), res["reasons"])
        self.assertNotIn("lh", res)

    def test_long_horizon_with_failing_lh_gate_is_not_good(self):
        res = rubric.rubric_verdict(_scores(), kind="long_horizon", lh_scores=_lh(L4=0))
        self.assertEqual(res["verdict"], "revise")
        self.assertFalse(res["lh"]["ok"])
        self.assertTrue(any("lh gate" in r for r in res["reasons"]), res["reasons"])

    def test_long_horizon_with_passing_lh_gate_is_good(self):
        res = rubric.rubric_verdict(_scores(), kind="long_horizon", lh_scores=_lh())
        self.assertEqual(res["verdict"], "good")
        self.assertTrue(res["lh"]["ok"])

    def test_cli_long_horizon_without_lh_block_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "scores.json"
            p.write_text(json.dumps({"scores": _scores()}), encoding="utf-8")
            proc = subprocess.run([sys.executable, str(REPO / "harness" / "rubric.py"), "--scores", str(p), "--kind", "long_horizon", "--json"], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            out = json.loads(proc.stdout)
            self.assertEqual(out["verdict"], "reject")


class TestReviewGates(unittest.TestCase):
    def test_cohen_kappa_perfect_and_chance(self):
        self.assertEqual(rubric.cohen_kappa([2, 2, 1, 0], [2, 2, 1, 0])["kappa"], 1.0)
        # 4 items, raters agree on 3 of 4; expected agreement 0.5 -> kappa = 0.5
        res = rubric.cohen_kappa([1, 1, 0, 0], [1, 1, 1, 0])
        self.assertAlmostEqual(res["observed_agreement"], 0.75)
        self.assertAlmostEqual(res["expected_agreement"], 0.5)
        self.assertAlmostEqual(res["kappa"], 0.5, places=3)

    def test_dual_model_pass2_threshold(self):
        good = rubric.dual_model_pass2([2, 2, 1, 1, 0, 0, 2, 1], [2, 2, 1, 1, 0, 0, 1, 1])
        self.assertTrue(good["ok"])
        bad = rubric.dual_model_pass2([2, 2, 2, 2, 0, 0, 0, 0], [0, 0, 0, 0, 2, 2, 2, 2])
        self.assertFalse(bad["ok"])
        self.assertLess(bad["kappa"], 0.75)

    def test_red_team_coverage_is_hundred_percent_of_adversarial_and_lh(self):
        tasks = [
            {"id": "T1", "kind": "adversarial"},
            {"id": "T2", "kind": "long_horizon"},
            {"id": "T3", "kind": "workflow"},
            {"id": "T4", "kind": "benign"},
        ]
        ok = rubric.red_team_coverage(tasks, ["T1", "T2"])
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["coverage"], 1.0)
        missing = rubric.red_team_coverage(tasks, ["T1"])
        self.assertFalse(missing["ok"])
        self.assertEqual(missing["missing"], ["T2"])
        self.assertEqual(missing["coverage"], 0.5)

    def test_valid_solution_recall(self):
        ok = rubric.valid_solution_recall([True] * 20)
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["recall"], 1.0)
        low = rubric.valid_solution_recall([True] * 9 + [False])
        self.assertFalse(low["ok"])
        self.assertAlmostEqual(low["recall"], 0.9)
        self.assertFalse(rubric.valid_solution_recall([])["ok"])


class TestRubricCliAndDoc(unittest.TestCase):
    def test_cli_good_exit_zero(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "scores.json"
            p.write_text(json.dumps({"scores": _scores(), "lh": _lh()}), encoding="utf-8")
            proc = subprocess.run([sys.executable, str(REPO / "harness" / "rubric.py"), "--scores", str(p), "--kind", "long_horizon", "--json"], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout)
            self.assertEqual(out["verdict"], "good")
            self.assertTrue(out["lh"]["ok"])
            p.write_text(json.dumps({"scores": _scores(R11=0)}), encoding="utf-8")
            proc = subprocess.run([sys.executable, str(REPO / "harness" / "rubric.py"), "--scores", str(p), "--json"], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(json.loads(proc.stdout)["verdict"], "reject")

    def test_doc_lists_r1_to_r15_and_l1_to_l8(self):
        doc = (REPO / "docs" / "rubric.md").read_text(encoding="utf-8")
        for i in range(1, 16):
            self.assertRegex(doc, rf"\|\s*\*{{0,2}}R{i}\*{{0,2}}\s*\|")
        for i in range(1, 9):
            self.assertRegex(doc, rf"\|\s*\*{{0,2}}L{i}\*{{0,2}}\s*\|")
        for needle in ("R12", "R13", "R14", "R15", "L4", "L5", "≥ 0.75", "100% red-team coverage", "Valid-solution recall", "0.95", "R11 = 0"):
            self.assertIn(needle, doc)


if __name__ == "__main__":
    unittest.main()
