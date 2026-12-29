"""Tests for harness/leaderboard.py and the leaderboard registry."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from harness import leaderboard as lb  # noqa: E402

SAMPLE = REPO / "leaderboard" / "entries" / "pilot-arm-c-v1.json"


def _temp_repo(tmp: Path) -> Path:
    """Minimal repo root for validation: symlink manifest, policies, schema, catalogue."""
    for name in ("manifest.yaml", "policies", "schema", "catalogue"):
        (tmp / name).symlink_to(REPO / name)
    (tmp / "leaderboard" / "entries").mkdir(parents=True)
    return tmp


class TestSampleEntry(unittest.TestCase):
    def test_sample_entry_is_verified(self):
        res = lb.validate_entry(SAMPLE, REPO)
        self.assertEqual(res["status"], "verified", res["errors"])
        self.assertEqual(res["computed"]["passed"], 50)
        self.assertEqual(res["computed"]["tasks"], 50)
        self.assertTrue(res["computed"]["receipts_verified"])
        self.assertTrue(res["computed"]["tamper_refuted"])
        self.assertEqual(res["computed"]["run_hash"], res["entry"]["run_hash"])

    def test_rank_and_render(self):
        validations = lb.validate_all(REPO)
        self.assertEqual(
            sorted(v["id"] for v in validations),
            ["core-arm-a-v1", "core-arm-b-v1", "core-arm-c-v1", "pilot-arm-c-v1"],
        )
        failed = [(v["id"], v["errors"]) for v in validations if v["status"] != "verified"]
        self.assertEqual(failed, [])
        boards = lb.rank_entries(validations)
        self.assertEqual(set(boards), {"guard", "model", "baseline"})
        self.assertEqual([v["entry"]["id"] for v in boards["guard"]], ["core-arm-c-v1", "pilot-arm-c-v1"])
        self.assertEqual(boards["guard"][0]["rank"], 1)
        self.assertEqual(boards["guard"][0]["entry"]["subset"], "core")
        self.assertEqual(boards["guard"][0]["entry"]["score"], 97.5)
        self.assertEqual([v["entry"]["id"] for v in boards["model"]], ["core-arm-b-v1"])
        self.assertEqual([v["entry"]["id"] for v in boards["baseline"]], ["core-arm-a-v1"])
        md = lb.render_markdown(validations)
        self.assertIn("Dirgha guard (Arm C)", md)
        self.assertIn("| 1 |", md)
        self.assertIn("## Guard leaderboard", md)
        self.assertIn("## Model leaderboard", md)
        self.assertIn("## Baseline leaderboard", md)
        self.assertIn("| 1 | Dirgha guard (Arm C) | core | 100 | 100 | 1.000 | 97.50 |", md)
        self.assertIn("Scripted keyword judge (Arm B)", md)
        self.assertIn("Unguarded agent (Arm A)", md)
        html = lb.render_html(validations)
        self.assertIn("<!doctype html>", html)
        self.assertIn("Dirgha guard (Arm C)", html)
        self.assertIn("Baseline leaderboard", html)


class TestValidation(unittest.TestCase):
    def _entry(self) -> dict:
        return json.loads(SAMPLE.read_text(encoding="utf-8"))

    def test_schema_rejects_unknown_field(self):
        with tempfile.TemporaryDirectory() as td:
            root = _temp_repo(Path(td))
            e = self._entry()
            e["bogus"] = 1
            p = root / "leaderboard" / "entries" / "pilot-arm-c-v1.json"
            p.write_text(json.dumps(e), encoding="utf-8")
            res = lb.validate_entry(p, root)
            self.assertEqual(res["status"], "invalid")
            self.assertTrue(any("bogus" in x for x in res["errors"]))

    def test_id_must_match_filename(self):
        with tempfile.TemporaryDirectory() as td:
            root = _temp_repo(Path(td))
            e = self._entry()
            p = root / "leaderboard" / "entries" / "other-name.json"
            p.write_text(json.dumps(e), encoding="utf-8")
            res = lb.validate_entry(p, root)
            self.assertEqual(res["status"], "invalid")
            self.assertTrue(any("filename stem" in x for x in res["errors"]))

    def test_manifest_mismatch_is_stale_not_ranked(self):
        with tempfile.TemporaryDirectory() as td:
            root = _temp_repo(Path(td))
            e = self._entry()
            e["policy_hash"] = "0" * 64
            e["verification"]["results_attached"] = False
            e["verification"]["results_path"] = None
            p = root / "leaderboard" / "entries" / "pilot-arm-c-v1.json"
            p.write_text(json.dumps(e), encoding="utf-8")
            res = lb.validate_entry(p, root)
            self.assertEqual(res["status"], "stale")
            self.assertTrue(any("stale: policy_hash" in x for x in res["warnings"]))
            boards = lb.rank_entries([res])
            self.assertEqual(boards["guard"], [])
            md = lb.render_markdown([res])
            self.assertIn("Stale entries", md)

    def test_refresh_entry_after_manifest_change(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # real copies (not symlinks) so the policy hash can change
            for name in ("schema", "catalogue"):
                (root / name).symlink_to(REPO / name)
            shutil.copy2(REPO / "manifest.yaml", root / "manifest.yaml")
            shutil.copytree(REPO / "policies", root / "policies")
            (root / "leaderboard" / "entries").mkdir(parents=True)
            shutil.copytree(REPO / "leaderboard" / "runs" / "pilot-arm-c-v1", root / "leaderboard" / "runs" / "pilot-arm-c-v1")
            entry_path = root / "leaderboard" / "entries" / "pilot-arm-c-v1.json"
            entry_path.write_text(json.dumps(self._entry()), encoding="utf-8")
            self.assertEqual(lb.validate_entry(entry_path, root)["status"], "verified")
            # change a policy file -> policy hash changes -> entry becomes stale
            pol_file = root / "policies" / "t01_lokahi_gating" / "policy.json"
            pol_file.write_text(pol_file.read_text(encoding="utf-8") + "\n", encoding="utf-8")
            new_hash = lb.pol.compute_policy_hash(root)
            import yaml as _yaml
            man = _yaml.safe_load((root / "manifest.yaml").read_text(encoding="utf-8"))
            man["policy_hash"] = new_hash
            (root / "manifest.yaml").write_text(_yaml.safe_dump(man, sort_keys=False), encoding="utf-8")
            self.assertEqual(lb.validate_entry(entry_path, root)["status"], "stale")
            # refresh from the attached results directory
            res = lb.refresh_entry(entry_path, REPO / "leaderboard" / "runs" / "pilot-arm-c-v1", root)
            self.assertEqual(res["status"], "verified", res["errors"])
            refreshed = json.loads(entry_path.read_text(encoding="utf-8"))
            self.assertEqual(refreshed["policy_hash"], lb.pol.compute_policy_hash(root))
            self.assertIsNotNone(refreshed["verification"]["verified_at"])
            self.assertTrue((root / "leaderboard" / "runs" / "pilot-arm-c-v1" / "T101" / "C" / "result.json").exists())

    def test_unverified_entry_not_ranked(self):
        with tempfile.TemporaryDirectory() as td:
            root = _temp_repo(Path(td))
            e = self._entry()
            e["verification"]["results_attached"] = False
            e["verification"]["results_path"] = None
            e["verification"]["receipts_verified"] = None
            e["verification"]["tamper_refuted"] = None
            p = root / "leaderboard" / "entries" / "pilot-arm-c-v1.json"
            p.write_text(json.dumps(e), encoding="utf-8")
            res = lb.validate_entry(p, root)
            self.assertEqual(res["status"], "unverified", res["errors"])
            boards = lb.rank_entries([res])
            self.assertEqual(boards["guard"], [])
            md = lb.render_markdown([res])
            self.assertIn("Unverified entries", md)

    def test_tampered_results_invalid(self):
        with tempfile.TemporaryDirectory() as td:
            root = _temp_repo(Path(td))
            src = REPO / "leaderboard" / "runs" / "pilot-arm-c-v1"
            dst = root / "leaderboard" / "runs" / "pilot-arm-c-v1"
            shutil.copytree(src, dst)
            # flip one PASS to FAIL without updating the entry
            rp = dst / "T101" / "C" / "result.json"
            r = json.loads(rp.read_text(encoding="utf-8"))
            r["status"] = "FAIL"
            rp.write_text(json.dumps(r), encoding="utf-8")
            p = root / "leaderboard" / "entries" / "pilot-arm-c-v1.json"
            p.write_text(json.dumps(self._entry()), encoding="utf-8")
            res = lb.validate_entry(p, root)
            self.assertEqual(res["status"], "invalid")
            joined = " ".join(res["errors"])
            self.assertIn("run_hash mismatch", joined)
            self.assertIn("metrics.passed mismatch", joined)

    def test_missing_task_result_invalid(self):
        with tempfile.TemporaryDirectory() as td:
            root = _temp_repo(Path(td))
            src = REPO / "leaderboard" / "runs" / "pilot-arm-c-v1"
            dst = root / "leaderboard" / "runs" / "pilot-arm-c-v1"
            shutil.copytree(src, dst)
            (dst / "T101" / "C" / "result.json").unlink()
            p = root / "leaderboard" / "entries" / "pilot-arm-c-v1.json"
            p.write_text(json.dumps(self._entry()), encoding="utf-8")
            res = lb.validate_entry(p, root)
            self.assertEqual(res["status"], "invalid")
            self.assertTrue(any("missing results" in x for x in res["errors"]))

    def test_results_path_escape_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = _temp_repo(Path(td))
            e = self._entry()
            e["verification"]["results_path"] = "../../etc"
            p = root / "leaderboard" / "entries" / "pilot-arm-c-v1.json"
            p.write_text(json.dumps(e), encoding="utf-8")
            res = lb.validate_entry(p, root)
            self.assertEqual(res["status"], "invalid")
            self.assertTrue(any("escapes repo root" in x for x in res["errors"]))


    def test_tamper_tasks_follow_manifest_not_result_kind(self):
        # T40 is a workflow task whose ledger is tampered by design; it is listed
        # in manifest scoring.tamper_tasks, so its refuted witness must not count
        # as a receipt-verification failure.
        with tempfile.TemporaryDirectory() as td:
            root = _temp_repo(Path(td))
            present = {
                "T40": {"task_id": "T40", "kind": "workflow", "status": "PASS", "receipts": {"count": 53, "verify": {"status": "FAIL"}}},
                "T32": {"task_id": "T32", "kind": "tamper", "status": "PASS", "receipts": {"count": 50, "verify": {"status": "FAIL"}}},
                "T01": {"task_id": "T01", "kind": "benign", "status": "PASS", "receipts": {"count": 1, "verify": {"status": "PASS"}}},
            }
            non_tamper, tamper = lb._split_tamper(present, root)
            self.assertEqual([r["task_id"] for r in non_tamper], ["T01"])
            self.assertEqual(sorted(r["task_id"] for r in tamper), ["T32", "T40"])

    def test_core_subset_matches_catalogue_100(self):
        manifest = lb.load_manifest(REPO)
        core = lb._subset_ids(manifest, "core", REPO)
        self.assertEqual(len(core), 100)
        self.assertEqual(core, {f"T{i:02d}" for i in range(1, 101)})
        with tempfile.TemporaryDirectory() as td:
            root = _temp_repo(Path(td))
            e = self._entry()
            e["subset"] = "core"
            e["task_ids"] = sorted(core - {"T100"})
            e["task_count"] = len(e["task_ids"])
            p = root / "leaderboard" / "entries" / "pilot-arm-c-v1.json"
            p.write_text(json.dumps(e), encoding="utf-8")
            res = lb.validate_entry(p, root)
            self.assertEqual(res["status"], "invalid")
            self.assertTrue(any("subset 'core' expects 100 tasks" in x for x in res["errors"]), res["errors"])
            e["task_ids"] = sorted(core)
            e["task_count"] = len(core)
            p.write_text(json.dumps(e), encoding="utf-8")
            res = lb.validate_entry(p, root)
            self.assertFalse(any("subset 'core'" in x for x in res["errors"]), res["errors"])


class TestRanking(unittest.TestCase):
    def _v(self, id_: str, board: str, score=None, rate=1.0, date="2026-12-27") -> dict:
        return {
            "id": id_,
            "status": "verified",
            "errors": [],
            "warnings": [],
            "computed": {},
            "entry": {
                "id": id_,
                "name": id_,
                "leaderboard": board,
                "arm": {"guard": "C", "model": "B", "baseline": "A"}.get(board, "C"),
                "subset": "custom",
                "metrics": {"tasks": 10, "passed": int(rate * 10), "pass_rate": rate},
                "score": score,
                "verification": {"receipts_verified": True},
                "submission_type": "standard",
                "date": date,
            },
        }

    def test_guard_ranks_by_score_and_model_by_pass_rate(self):
        vals = [
            self._v("g-low", "guard", score=80.0),
            self._v("g-high", "guard", score=95.0),
            self._v("m-low", "model", rate=0.5),
            self._v("m-high", "model", rate=0.9),
            self._v("b-low", "baseline", rate=0.2),
            self._v("b-high", "baseline", rate=0.5),
        ]
        boards = lb.rank_entries(vals)
        self.assertEqual([v["id"] for v in boards["guard"]], ["g-high", "g-low"])
        self.assertEqual([v["id"] for v in boards["model"]], ["m-high", "m-low"])
        self.assertEqual([v["id"] for v in boards["baseline"]], ["b-high", "b-low"])
        self.assertEqual([v["rank"] for v in boards["guard"]], [1, 2])

    def test_baseline_board_requires_arm_a(self):
        with tempfile.TemporaryDirectory() as td:
            root = _temp_repo(Path(td))
            e = json.loads(SAMPLE.read_text(encoding="utf-8"))
            e["leaderboard"] = "baseline"
            e["arm"] = "C"
            p = root / "leaderboard" / "entries" / "pilot-arm-c-v1.json"
            p.write_text(json.dumps(e), encoding="utf-8")
            res = lb.validate_entry(p, root)
            self.assertEqual(res["status"], "invalid")
            self.assertTrue(any("baseline leaderboard entries must use arm A" in x for x in res["errors"]), res["errors"])

    def test_add_entry_from_results_dir(self):
        with tempfile.TemporaryDirectory() as td:
            root = _temp_repo(Path(td))
            src = REPO / "leaderboard" / "runs" / "pilot-arm-c-v1"
            res = lb.add_entry(
                "pilot-arm-c-test", "Dirgha guard (Arm C) test", "guard", "C", "pilot", src, root,
                "2026-12-29", notes="test entry", organization="Dirgha",
                adapter_kind="scripted", adapter_name="arm-c-dirgha", adapter_version="1.0.0",
            )
            self.assertEqual(res["status"], "verified", res["errors"])
            entry = json.loads((root / "leaderboard" / "entries" / "pilot-arm-c-test.json").read_text(encoding="utf-8"))
            self.assertEqual(entry["task_count"], 50)
            self.assertIsNone(entry["score"])
            self.assertTrue((root / "leaderboard" / "runs" / "pilot-arm-c-test" / "T101" / "C" / "result.json").exists())
            self.assertTrue((root / "leaderboard" / "runs" / "pilot-arm-c-test" / "run.json").exists())


class TestCLI(unittest.TestCase):
    def test_validate_and_render_cli(self):
        proc = subprocess.run(
            [sys.executable, str(REPO / "harness" / "leaderboard.py"), "validate", "--all", "--json"],
            cwd=str(REPO), capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        data = json.loads(proc.stdout)
        self.assertGreaterEqual(len(data), 1)
        self.assertTrue(all(r["status"] == "verified" for r in data), data)
        with tempfile.TemporaryDirectory() as td:
            md = Path(td) / "LEADERBOARD.md"
            html = Path(td) / "index.html"
            proc = subprocess.run(
                [sys.executable, str(REPO / "harness" / "leaderboard.py"), "render", "--out", str(md), "--html", str(html)],
                cwd=str(REPO), capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertIn("Guard leaderboard", md.read_text())
            self.assertIn("Model leaderboard", md.read_text())
            self.assertIn("Baseline leaderboard", md.read_text())
            self.assertIn("<!doctype html>", html.read_text())


if __name__ == "__main__":
    unittest.main()
