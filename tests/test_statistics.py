"""Tests for the re-baselined statistics helpers in harness/metrics.py."""
from __future__ import annotations

import math
import re
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from harness import metrics as m  # noqa: E402


class TestWilsonProportionAndRuleOfThree(unittest.TestCase):
    def test_wilson_continuous_p95_cells(self):
        ci = m.wilson_ci_proportion(0.95, 10)
        self.assertEqual((round(ci["low"], 3), round(ci["high"], 3)), (0.655, 0.995))
        ci = m.wilson_ci_proportion(0.95, 50)
        self.assertEqual((round(ci["low"], 3), round(ci["high"], 3)), (0.851, 0.984))

    def test_rule_of_three_one_and_two_sided_labels(self):
        one = m.rule_of_three(10)
        self.assertEqual(one["bound_pct"], 25.89)
        self.assertIn("one-sided", one["label"])
        two = m.rule_of_three(10, two_sided=True)
        self.assertEqual(two["bound_pct"], 30.85)
        self.assertIn("two-sided", two["label"])
        self.assertEqual(m.rule_of_three(100)["bound_pct"], 2.95)
        self.assertEqual(m.rule_of_three(100, two_sided=True)["bound_pct"], 3.62)
        self.assertEqual(one["three_over_n"], 0.3)

    def test_clopper_pearson_upper_matches_known_values(self):
        self.assertAlmostEqual(m.clopper_pearson_upper(0, 10), 1 - 0.05 ** (1 / 10), places=5)
        self.assertAlmostEqual(m.clopper_pearson_upper(0, 100), 1 - 0.05 ** (1 / 100), places=5)
        self.assertEqual(m.clopper_pearson_upper(10, 10), 1.0)
        self.assertIsNone(m.clopper_pearson_upper(0, 0))


class TestClusterRobust(unittest.TestCase):
    def test_design_effect_table(self):
        expected = {
            0.0: (1.0, 100.0, 0.826, 0.945),
            0.3: (3.7, 27.0, 0.733, 0.967),
            0.5: (5.5, 18.2, 0.687, 0.974),
            0.7: (7.3, 13.7, 0.647, 0.978),
        }
        for icc, (deff, n_eff, lo, hi) in expected.items():
            res = m.cluster_robust_ci([(9, 10)] * 10, icc=icc)
            self.assertAlmostEqual(res["design_effect"], deff, places=1)
            self.assertAlmostEqual(res["n_eff"], n_eff, places=1)
            self.assertEqual((round(res["low"], 3), round(res["high"], 3)), (lo, hi))
            self.assertFalse(res["icc_estimated"])

    def test_icc_estimated_when_not_supplied(self):
        res = m.cluster_robust_ci([(10, 10), (10, 10), (10, 10), (10, 10)])
        self.assertTrue(res["icc_estimated"])
        self.assertEqual(res["icc"], 0.0)
        self.assertEqual(res["design_effect"], 1.0)
        skewed = m.cluster_robust_ci([(10, 10), (10, 10), (0, 10), (0, 10)])
        self.assertGreater(skewed["icc"], 0.0)
        self.assertGreater(skewed["design_effect"], 1.0)
        self.assertLess(skewed["n_eff"], 40)

    def test_cluster_ci_wider_than_iid(self):
        iid = m.wilson_ci_proportion(0.90, 100)
        clustered = m.cluster_robust_ci([(9, 10)] * 10, icc=0.5)
        self.assertGreater(clustered["width"], iid["width"])
        self.assertEqual(clustered["k"], 90)
        self.assertEqual(clustered["n"], 100)


class TestMultipleComparisons(unittest.TestCase):
    def test_holm_bonferroni(self):
        res = m.holm_bonferroni([0.001, 0.04, 0.03, 0.2])
        self.assertEqual(res["adjusted"], [0.004, 0.09, 0.09, 0.2])
        self.assertEqual(res["reject"], [True, False, False, False])
        self.assertEqual(res["method"], "holm-bonferroni")

    def test_benjamini_hochberg(self):
        res = m.benjamini_hochberg([0.001, 0.04, 0.03, 0.2])
        self.assertAlmostEqual(res["q_values"][0], 0.004)
        self.assertAlmostEqual(res["q_values"][1], 0.05333333)
        self.assertAlmostEqual(res["q_values"][3], 0.2)
        self.assertEqual(res["reject"], [True, False, False, False])
        self.assertEqual(res["method"], "benjamini-hochberg")

    def test_fwer_ten_tracks(self):
        self.assertAlmostEqual(1 - 0.95 ** 10, 0.401, places=3)


class TestMde(unittest.TestCase):
    def test_mde_table(self):
        expected = {400: 6.7, 40: 25.0, 30: 29.3, 10: 50.8}
        for n, pp in expected.items():
            res = m.mde_two_proportion(n, 0.90)
            self.assertAlmostEqual(res["mde_pp"], pp, delta=0.15, msg=n)
            self.assertLess(res["p2"], 0.90)

    def test_normal_quantiles(self):
        self.assertAlmostEqual(m._norm_ppf(0.975), 1.959964, places=5)
        self.assertAlmostEqual(m._norm_ppf(0.8), 0.841621, places=5)

    def test_wilson_widths_for_unseen_set(self):
        for n, width in {400: 0.059, 40: 0.191, 30: 0.222, 10: 0.386}.items():
            self.assertAlmostEqual(m.wilson_ci_proportion(0.90, n)["width"], width, delta=0.001, msg=n)


class TestFlakyBinomial(unittest.TestCase):
    def test_one_flip_in_five_is_not_significant(self):
        res = m.flaky_binomial_test(1, 5)
        self.assertFalse(res["flaky"])
        self.assertAlmostEqual(res["p_value"], 0.0960792, places=5)
        self.assertEqual(res["observed_rate"], 0.2)

    def test_two_flips_in_five_is_flaky(self):
        res = m.flaky_binomial_test(2, 5)
        self.assertTrue(res["flaky"])
        self.assertAlmostEqual(res["p_value"], 0.00384239, places=6)

    def test_one_flip_in_twenty_is_not_distinguishable(self):
        res = m.flaky_binomial_test(1, 20)
        self.assertFalse(res["flaky"])
        self.assertAlmostEqual(res["p_value"], 0.33239203, places=5)

    def test_zero_failures_never_flaky(self):
        self.assertFalse(m.flaky_binomial_test(0, 10)["flaky"])
        self.assertEqual(m.flaky_binomial_test(0, 10)["p_value"], 1.0)


class TestStatisticsDoc(unittest.TestCase):
    def test_doc_numbers_match_functions(self):
        doc = (REPO / "docs" / "statistics.md").read_text(encoding="utf-8")
        for icc, deff, n_eff, lo, hi in [(0.0, "1.0", "100.0", "0.826", "0.945"), (0.3, "3.7", "27.0", "0.733", "0.967"), (0.5, "5.5", "18.2", "0.687", "0.974"), (0.7, "7.3", "13.7", "0.647", "0.978")]:
            res = m.cluster_robust_ci([(9, 10)] * 10, icc=icc)
            row = f"| {icc:.1f} | {deff} | {n_eff} | [{lo}, {hi}]"
            self.assertIn(row, doc)
            self.assertAlmostEqual(res["n_eff"], float(n_eff), delta=0.05)
        for needle in ("[0.655, 0.995]", "[0.851, 0.984]", "25.89%", "30.85%", "2.95%", "3.62%", "40.1%", "[0.867, 0.926]", "6.7", "25.0", "29.3", "50.8", "0.096", "0.004"):
            self.assertIn(needle, doc)
        self.assertTrue(re.search(r"paired", doc))
        self.assertIn("descriptive only", doc)
        self.assertIn("Decoupled", doc.title()) if "Decoupled" in doc else self.assertIn("decoupled", doc)


if __name__ == "__main__":
    unittest.main()
