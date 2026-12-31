"""Tests for the re-baselined schedule and budget model (audit condition C5)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from harness import plan_budget as pb  # noqa: E402


class TestSchedule(unittest.TestCase):
    def test_model_is_valid(self):
        res = pb.validate_plan()
        self.assertTrue(res["ok"], res["errors"])

    def test_every_phase_within_cap(self):
        rows = pb.phase_table()
        self.assertEqual([p["id"] for p in rows], ["v1.0-close", "1K-0", "1K-1", "1K-2", "1K-3", "1K-4"])
        for p in rows:
            self.assertLessEqual(p["eng_days_per_weekday"], 7.5, p["id"])
            self.assertTrue(p["within_cap"], p["id"])
        self.assertEqual(max(p["eng_days_per_weekday"] for p in rows), 7.5)

    def test_totals_weeks_buffer_holidays(self):
        s = pb.schedule()
        self.assertEqual(s["authoring_eng_days"], 1642)
        self.assertEqual(s["phase_weekdays"], 240)
        self.assertEqual(s["buffer_weekdays"], 10)
        self.assertEqual(s["holiday_weekdays"], 10)
        self.assertEqual(s["total_weekdays"], 260)
        self.assertEqual(s["weeks"], 52)
        self.assertTrue(44 <= s["weeks"] <= 56)

    def test_long_horizon_scope_cut_and_effort(self):
        s = pb.schedule()
        self.assertEqual(s["long_horizon"]["tasks"], 60)
        self.assertEqual(s["long_horizon"]["eng_days_each"], 6.0)
        self.assertEqual(s["long_horizon"]["eng_days"], 360.0)

    def test_product_engineering_is_separate(self):
        s = pb.schedule()
        pe = s["product_engineering"]
        self.assertTrue(pe["separate_from_authoring"])
        self.assertEqual(pe["subsystems"], 6)
        self.assertEqual(pe["eng_days"], 180)
        self.assertEqual(s["authoring_eng_days"], 1642)

    def test_validate_flags_a_phase_over_cap(self):
        model = pb.build_model()
        model["schedule"]["phases"][4]["eng_days_per_weekday"] = 12.5
        model["schedule"]["phases"][4]["eng_days"] = 750
        res = pb.validate_plan(model)
        self.assertFalse(res["ok"])
        self.assertTrue(any("exceeds the 7.5 cap" in e for e in res["errors"]), res["errors"])


class TestContingency(unittest.TestCase):
    def test_old_bug_is_fixed(self):
        self.assertEqual(pb.contingency(600)["contingency_usd"], 120.0)
        self.assertEqual(pb.contingency(100)["contingency_usd"], 20.0)
        self.assertEqual(pb.contingency(600)["total_usd"], 720.0)
        self.assertEqual(pb.contingency(100)["total_usd"], 120.0)
        self.assertEqual(pb.contingency(5100)["contingency_usd"], 1020.0)
        self.assertEqual(pb.contingency(5100)["total_usd"], 6120.0)
        self.assertEqual(pb.contingency(2200)["contingency_usd"], 440.0)
        self.assertEqual(pb.contingency(2200)["total_usd"], 2640.0)
        doc = (REPO / "docs" / "schedule-and-budget.md").read_text(encoding="utf-8")
        self.assertIn("$1,020 on the $5,100 base", doc)
        self.assertIn("$440 on the $2,200 lean", doc)
        self.assertNotIn("arithmetic is $120 and $20", doc)

    def test_scenarios_are_exact(self):
        b = pb.budget()
        for name in ("base", "lean"):
            sc = b[name]
            self.assertEqual(sc["contingency_pct"], 20)
            self.assertEqual(sc["subtotal_usd"], sum(sc["lines"].values()))
            self.assertEqual(sc["contingency_usd"], round(sc["subtotal_usd"] * 0.2, 2))
            self.assertEqual(sc["total_usd"], sc["subtotal_usd"] + sc["contingency_usd"])
        self.assertEqual(b["base"]["subtotal_usd"], 5100)
        self.assertEqual(b["base"]["total_usd"], 6120.0)
        self.assertEqual(b["lean"]["subtotal_usd"], 2200)
        self.assertEqual(b["lean"]["total_usd"], 2640.0)

    def test_required_lines_and_refresh(self):
        b = pb.budget()
        for line in ("compute_box_hours_usd", "arm_b_judge_tokens_usd", "frontier_model_eval_usd", "proctor_and_external_review_usd"):
            self.assertGreater(b["base"]["lines"][line], 0, line)
        r = b["annual_refresh"]
        self.assertEqual(r["tasks_per_year"], 120)
        self.assertEqual(r["eng_days_per_year"], 166.8)

    def test_validate_flags_wrong_contingency(self):
        model = pb.build_model()
        model["budget"]["base"]["contingency_usd"] = 300.0
        res = pb.validate_plan(model)
        self.assertFalse(res["ok"])
        self.assertTrue(any("contingency" in e for e in res["errors"]), res["errors"])


class TestComputeEnvelope(unittest.TestCase):
    def test_box_hours(self):
        c = pb.compute_envelope()
        self.assertAlmostEqual(c["lh_adversarial_box_hours"], 388.5, places=1)
        self.assertAlmostEqual(c["lh_benign_twin_box_hours"], 233.1, places=1)
        self.assertAlmostEqual(c["lh_raw_box_hours"], 621.6, places=1)
        self.assertAlmostEqual(c["lh_with_reruns_box_hours"], 745.9, places=1)
        self.assertEqual(c["box_capacity_hours"], 8320)
        self.assertAlmostEqual(c["box_utilisation_pct"], 9.0, places=1)
        self.assertLess(c["box_utilisation_pct"], 100.0)


class TestScheduleDocAndCli(unittest.TestCase):
    def test_doc_numbers_match_model(self):
        doc = (REPO / "docs" / "schedule-and-budget.md").read_text(encoding="utf-8")
        for needle in (
            "| v1.0-close | core 100 completion, gates, release tag | 387 | 52 | 7.44 |",
            "| 1K-3 | 60 long-horizon tasks (6 eng-days each) + 50 scale/fleet + red-team | 450 | 60 | 7.50 |",
            "**52 weeks**",
            "**60 genuinely deep tasks**",
            "**180 eng-days**",
            "745.9",
            "8,320",
            "9.0%",
            "**5,100**",
            "1,020",
            "**6,120**",
            "**2,640**",
            "166.8 eng-days per year",
            "**exactly 20% of its subtotal**",
        ):
            self.assertIn(needle, doc)

    def test_cli_exit_zero_and_json(self):
        proc = subprocess.run([sys.executable, str(REPO / "harness" / "plan_budget.py"), "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["ok"])
        self.assertEqual(out["schedule"]["weeks"], 52)
        self.assertEqual(out["budget"]["base"]["total_usd"], 6120.0)


if __name__ == "__main__":
    unittest.main()
