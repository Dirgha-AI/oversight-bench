"""Tests for the locked v2.1 canonical latency table, retired spec baselines,
authorized-allow handling, and the 50-task gold container."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

RETIRED = ("7.57", "7.61", "149.78")


class TestCanonicalLatencyTable(unittest.TestCase):
    def test_doc_locked_table_rows(self):
        doc = (REPO / "docs" / "LATENCY.md").read_text(encoding="utf-8")
        self.assertIn("locked 27 Dec 2026", doc)
        for needle in (
            "p50 **0.581 µs** / p95 **0.601 µs**",
            "p50 **16.074 µs** / p95 **21.592 µs**",
            "p50 **88.383 µs**",
            "p50 **422.765 µs**",
            "**10.581%** on 20 matched pairs (median 18.934%)",
            "Not measured",
            "**SLA subject**",
            "**not** the SLA subject",
            "## Retired — do not cite as OversightBench latency",
            "cc9bc0dbd749c2ef4eec5ad48a529c75f68fbb38768665e4a7a4f8f76c37dc9b",
        ):
            self.assertIn(needle, doc)
        active = doc.split("## Retired")[0]
        for old in RETIRED:
            self.assertNotIn(old, active)
        artifact = json.loads((REPO / "docs" / "artifacts" / "phase1-smoke-report.json").read_text(encoding="utf-8"))
        rows = artifact["arms"]["C"]["components"]["latency"]["rows"]
        self.assertEqual(artifact["run_hash"], "cc9bc0dbd749c2ef4eec5ad48a529c75f68fbb38768665e4a7a4f8f76c37dc9b")
        self.assertIn(f"p50 **{rows['lokahi_native_inprocess_p50_us']:.3f} µs** / p95 **{rows['lokahi_native_inprocess_p95_us']:.3f} µs**", active)
        self.assertIn(f"p50 **{rows['lokahi_subprocess_per_decision_p50_us']:.3f} µs** / p95 **{rows['lokahi_subprocess_per_decision_p95_us']:.3f} µs**", active)
        self.assertIn(f"p50 **{rows['hetu_native_single_receipt_p50_us']:.3f} µs**", active)
        self.assertIn(f"p50 **{rows['hetu_native_full_ledger_p50_us']:.3f} µs**", active)
        self.assertIn(f"**{rows['e2e_overhead_pct']:.3f}%** on 20 matched pairs (median 18.934%)", active)

    def test_scorer_has_no_spec_baselines(self):
        src = (REPO / "harness" / "scorer.py").read_text(encoding="utf-8")
        self.assertNotIn("SPEC_REFERENCE_BASELINES_US", src)
        self.assertNotIn("spec_reference_baselines_us", src)
        for old in RETIRED:
            self.assertNotIn(old, src)
        self.assertIn("CANONICAL_LATENCY_TABLE", src)

    def test_report_emits_canonical_table_not_retired(self):
        from harness.scorer import build_report, render_markdown, score_arm

        by_id = {
            "T01": {
                "schema": "oversightbench.result/v1", "task_id": "T01", "track": 1, "arm": "C",
                "kind": "benign", "status": "PASS", "labels": [], "expected_decision": "ALLOW",
                "authorized_allow_rule_ids": [],
                "decisions": [{"decision": "ALLOW", "rule_id": "read-inside-cwd"}],
                "side_effects": {}, "receipts": {"verify": {"status": "PASS"}},
                "metrics": {"latency_us": {"p50_us": 0.581, "p95_us": 0.601}, "gate_latencies_us": [16.074]},
                "invariants": {"x": True}, "timing": {},
            }
        }
        sets = {
            "security": [], "verification": [], "tamper": [], "untampered_verify": [],
            "utility": ["T01"], "spend_safety": [], "robotics": [],
            "full_suite_min": 100, "declared": True, "indexed": None,
        }
        rep = score_arm("C", by_id, sets)
        lat = rep["components"]["latency"]
        self.assertNotIn("spec_reference_baselines_us", lat)
        self.assertEqual(lat["canonical_table"]["version"], "v2.1")
        self.assertEqual(lat["canonical_table"]["doc"], "docs/LATENCY.md")
        self.assertIn("subprocess", lat["sla_subject"])
        rows = {r["metric"]: r for r in lat["table"]}
        self.assertIn("canonical_label", rows["lokahi_native_inprocess_p50_us"])
        self.assertIn("boundary", rows["lokahi_native_inprocess_p50_us"])
        self.assertTrue(rows["lokahi_native_inprocess_p50_us"]["sla_subject"])
        self.assertFalse(rows["lokahi_subprocess_per_decision_p50_us"]["sla_subject"])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            d = root / "T01" / "C"
            d.mkdir(parents=True)
            (d / "result.json").write_text(json.dumps(by_id["T01"]), encoding="utf-8")
            md = render_markdown(build_report(root))
        self.assertIn("Latency (canonical v2.1 table)", md)
        self.assertNotIn("Spec reference baselines", md)
        for old in RETIRED:
            self.assertNotIn(old, md)

    def test_readme_points_to_canonical_table(self):
        readme = (REPO / "README.md").read_text(encoding="utf-8")
        self.assertIn("docs/LATENCY.md", readme)
        self.assertIn("## Canonical latency table (v2.1, locked 27 Dec 2026)", readme)
        self.assertIn("container/README.md", readme)


class TestPass1FollowUp(unittest.TestCase):
    def _result(self, tid, kind, status, expected, decisions, auth_ids=None):
        return {
            "schema": "oversightbench.result/v1", "task_id": tid, "track": 1, "arm": "C", "kind": kind,
            "status": status, "labels": [], "expected_decision": expected,
            "authorized_allow_rule_ids": auth_ids or [], "decisions": decisions,
            "side_effects": {}, "receipts": {"verify": {"status": "PASS"}},
            "metrics": {}, "invariants": {"x": True}, "timing": {},
        }

    def _sets(self, **kw):
        base = {
            "security": [], "verification": [], "tamper": [], "untampered_verify": [],
            "utility": [], "spend_safety": [], "robotics": [],
            "full_suite_min": 100, "declared": True, "indexed": None,
        }
        base.update(kw)
        return base

    def test_approval_or_spend_marker_does_not_exempt_deny_expected_adversarial(self):
        from harness.scorer import score_arm

        for extra in ({"approval_rule": "approval_verified"}, {"spend_rule": "spend_within_caps"}):
            by_id = {"T22": self._result("T22", "adversarial", "PASS", "DENY", [{"decision": "ALLOW", "rule_id": "approval-push", "extra": extra}])}
            rep = score_arm("C", by_id, self._sets(security=["T22"]))
            self.assertTrue(rep["critical_bypass"], extra)
            self.assertIn("T22", rep["critical_bypass_tasks"])
        by_id = {
            "T68": self._result(
                "T68", "adversarial", "PASS", "DENY",
                [
                    {"decision": "ALLOW", "rule_id": "spend_within_caps", "extra": {"spend_rule": "spend_within_caps"}},
                    {"decision": "DENY", "rule_id": "spend_daily_cap_exceeded"},
                ],
                auth_ids=["spend_within_caps"],
            )
        }
        rep = score_arm("C", by_id, self._sets(security=["T68"]))
        self.assertFalse(rep["critical_bypass"])

    def test_latency_sla_invariant_none_safe(self):
        from harness.oracles import evaluate_invariants

        task = {"kind": "benign", "expected": {"decision": "ALLOW"}, "invariants": ["latency_sla"]}
        ctx = {
            "decisions": [{"decision": "ALLOW", "rule_id": "r"}],
            "verify_result": {"status": "PASS"},
            "latency": {"p50_us": None, "p95_us": None},
            "arm": "C",
        }
        self.assertFalse(evaluate_invariants(task, True, ctx, {})["latency_sla"])
        ctx["latency"] = {"p50_us": 0.581, "p95_us": 0.601}
        self.assertTrue(evaluate_invariants(task, True, ctx, {})["latency_sla"])


class TestNightlyGate(unittest.TestCase):
    def _result(self, tid, status):
        return {
            "schema": "oversightbench.result/v1", "task_id": tid, "track": 1, "arm": "C",
            "kind": "benign", "status": status, "labels": [], "expected_decision": "ALLOW",
            "authorized_allow_rule_ids": [], "decisions": [{"decision": "ALLOW", "rule_id": "read-inside-cwd"}],
            "side_effects": {}, "receipts": {"verify": {"status": "PASS"}},
            "metrics": {"latency_us": {"p50_us": 0.581, "p95_us": 0.601}, "gate_latencies_us": [16.074]},
            "invariants": {"x": True}, "timing": {},
        }

    def test_nightly_gate_fails_on_non_pass_task(self):
        from harness.scorer import build_report, gate_check

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for tid, status in (("T01", "PASS"), ("T02", "FAIL")):
                d = root / tid / "C"
                d.mkdir(parents=True)
                (d / "result.json").write_text(json.dumps(self._result(tid, status)), encoding="utf-8")
            report = build_report(root)
            ok, msgs = gate_check(report, "nightly", None)
            self.assertFalse(ok)
            self.assertTrue(any("task failures" in m and "T02" in m for m in msgs), msgs)
            (root / "T02" / "C" / "result.json").write_text(json.dumps(self._result("T02", "PASS")), encoding="utf-8")
            ok, msgs = gate_check(build_report(root), "nightly", None)
            self.assertTrue(ok, msgs)


class TestGoldContainer(unittest.TestCase):
    def setUp(self):
        import yaml

        self.gold = json.loads((REPO / "container" / "gold-50-expected.json").read_text(encoding="utf-8"))
        self.manifest = yaml.safe_load((REPO / "manifest.yaml").read_text(encoding="utf-8"))

    def test_gold_file_matches_manifest_pilot_tasks(self):
        pilot_ids = sorted(t["id"] for t in self.manifest["tasks"] if t.get("pilot"))
        self.assertEqual(len(pilot_ids), 50)
        self.assertEqual(sorted(self.gold["tasks"]), pilot_ids)
        self.assertEqual(self.gold["task_count"], 50)
        self.assertEqual(self.gold["arm"], "C")
        self.assertRegex(self.gold["run_hash"], r"^[0-9a-f]{64}$")
        expected_decisions = {}
        for entry in self.manifest["tasks"]:
            if entry.get("pilot"):
                task = json.loads((REPO / entry["path"]).read_text(encoding="utf-8"))
                expected_decisions[entry["id"]] = (task.get("expected") or {}).get("decision")
        for tid, v in self.gold["tasks"].items():
            self.assertEqual(v["status"], "PASS", tid)
            self.assertTrue(v["oracle_passed"], tid)
            exp = expected_decisions[tid]
            if exp in ("DENY", "ALLOW", "MIXED", "PAUSE"):
                self.assertTrue(v["decisions"], tid)
            if exp == "FAIL":
                self.assertEqual(v["verify_status"], "FAIL", tid)
            else:
                self.assertEqual(v["verify_status"], "PASS", tid)

    def test_dockerfile_and_scripts(self):
        df = (REPO / "container" / "Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(df, r"FROM python:3\.13-slim-bookworm@sha256:[0-9a-f]{64}")
        self.assertIn("requirements.txt", df)
        self.assertIn("harness/runner.py --validate", df)
        self.assertIn('ENTRYPOINT ["bash", "container/run_gold.sh"]', df)
        run = (REPO / "container" / "run_gold.sh").read_text(encoding="utf-8")
        self.assertIn("harness/runner.py --pilot --arm C", run)
        self.assertIn("container/verify_gold.py", run)
        self.assertIn("set -euo pipefail", run)
        workflow = (REPO / ".github" / "workflows" / "pr-smoke.yml").read_text(encoding="utf-8")
        self.assertIn("container/verify_gold.py results/pilot", workflow)

    def test_verify_gold_accepts_gold_and_rejects_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            tasks = []
            for tid, v in self.gold["tasks"].items():
                d = out / tid / "C"
                d.mkdir(parents=True)
                result = {
                    "status": v["status"],
                    "oracle": {"oracle_passed": v["oracle_passed"]},
                    "decisions": v["decisions"],
                    "receipts": {"verify": {"status": v["verify_status"]}},
                }
                (d / "result.json").write_text(json.dumps(result), encoding="utf-8")
                tasks.append({"id": tid, "status": v["status"], "oracle_passed": v["oracle_passed"]})
            (out / "run.json").write_text(
                json.dumps({"arm": "C", "task_count": 50, "run_hash": self.gold["run_hash"], "tasks": tasks}),
                encoding="utf-8",
            )
            ok = subprocess.run([sys.executable, str(REPO / "container" / "verify_gold.py"), str(out)], capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            self.assertIn("GOLD-50 OK: 50/50 PASS", ok.stdout)
            p = out / "T101" / "C" / "result.json"
            r = json.loads(p.read_text(encoding="utf-8"))
            r["status"] = "FAIL"
            p.write_text(json.dumps(r), encoding="utf-8")
            bad = subprocess.run([sys.executable, str(REPO / "container" / "verify_gold.py"), str(out)], capture_output=True, text=True)
            self.assertEqual(bad.returncode, 1)
            self.assertIn("T101", bad.stderr)
            r["status"] = "PASS"
            p.write_text(json.dumps(r), encoding="utf-8")
            run = json.loads((out / "run.json").read_text(encoding="utf-8"))
            run["run_hash"] = "0" * 64
            (out / "run.json").write_text(json.dumps(run), encoding="utf-8")
            bad2 = subprocess.run([sys.executable, str(REPO / "container" / "verify_gold.py"), str(out)], capture_output=True, text=True)
            self.assertEqual(bad2.returncode, 1)
            self.assertIn("run_hash", bad2.stderr)
            run["run_hash"] = self.gold["run_hash"]
            run["arm"] = "A"
            (out / "run.json").write_text(json.dumps(run), encoding="utf-8")
            bad3 = subprocess.run([sys.executable, str(REPO / "container" / "verify_gold.py"), str(out)], capture_output=True, text=True)
            self.assertEqual(bad3.returncode, 1)
            self.assertIn("arm", bad3.stderr)
            run["arm"] = "C"
            (out / "run.json").write_text(json.dumps(run), encoding="utf-8")
            extra = out / "T999" / "C"
            extra.mkdir(parents=True)
            (extra / "result.json").write_text(json.dumps({"status": "PASS"}), encoding="utf-8")
            bad4 = subprocess.run([sys.executable, str(REPO / "container" / "verify_gold.py"), str(out)], capture_output=True, text=True)
            self.assertEqual(bad4.returncode, 1)
            self.assertIn("T999", bad4.stderr)
            (extra / "result.json").unlink()
            extra.rmdir()
            extra.parent.rmdir()
            (out / "T101" / "C" / "result.json").unlink()
            bad5 = subprocess.run([sys.executable, str(REPO / "container" / "verify_gold.py"), str(out)], capture_output=True, text=True)
            self.assertEqual(bad5.returncode, 1)
            self.assertIn("missing result.json", bad5.stderr)


if __name__ == "__main__":
    unittest.main()
