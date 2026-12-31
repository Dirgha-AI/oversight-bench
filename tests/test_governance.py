"""Tests for governance: split disjointness, sealed-set custody, errata registry."""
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

from harness import errata, governance  # noqa: E402


def _copy_catalogue(tmp: Path) -> Path:
    (tmp / "catalogue").mkdir(parents=True)
    for name in ("id_map.json", "splits.json"):
        shutil.copy(REPO / "catalogue" / name, tmp / "catalogue" / name)
    (tmp / "tasks").mkdir()
    return tmp


class TestSplitAudit(unittest.TestCase):
    def test_repository_splits_are_family_disjoint(self):
        res = governance.split_audit(REPO)
        self.assertTrue(res["ok"], res["errors"])
        s = res["summary"]
        self.assertEqual(s["tasks_by_split"], {"public": 600, "held_out": 300, "sealed": 100})
        self.assertEqual(s["families_by_split"], {"public": 200, "held_out": 60, "sealed": 20})
        self.assertEqual(s["families_spanning_splits"], 0)
        self.assertTrue(s["family_disjoint"])
        self.assertEqual(s["built_non_public_tasks"], 0)
        self.assertIn("neutral third-party proctor", s["sealed_custody"])

    def test_audit_detects_a_family_spanning_splits(self):
        with tempfile.TemporaryDirectory() as td:
            root = _copy_catalogue(Path(td))
            doc = json.loads((root / "catalogue" / "id_map.json").read_text(encoding="utf-8"))
            tasks = doc["tasks"]
            target = next(t for t in tasks if t["split"] == "sealed")
            target["split"] = "public"
            (root / "catalogue" / "id_map.json").write_text(json.dumps(doc), encoding="utf-8")
            res = governance.split_audit(root)
            self.assertFalse(res["ok"])
            self.assertTrue(any("families span more than one split" in e for e in res["errors"]), res["errors"])

    def test_audit_detects_non_public_task_in_tree(self):
        with tempfile.TemporaryDirectory() as td:
            root = _copy_catalogue(Path(td))
            sealed = next(t for t in json.loads((root / "catalogue" / "id_map.json").read_text())["tasks"] if t["split"] == "sealed")
            d = root / "tasks" / sealed["track_slug"]
            d.mkdir(parents=True)
            (d / f"{sealed['id'].lower()}.json").write_text(json.dumps({"id": sealed["id"], "split": "sealed"}), encoding="utf-8")
            res = governance.split_audit(root)
            self.assertFalse(res["ok"])
            self.assertTrue(any("non-public tasks shipped" in e for e in res["errors"]), res["errors"])

    def test_governance_cli(self):
        proc = subprocess.run([sys.executable, str(REPO / "harness" / "governance.py"), "audit", str(REPO), "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["ok"])


class TestErrata(unittest.TestCase):
    def _record(self, **over) -> dict:
        rec = {
            "schema": "oversightbench.erratum/v1",
            "id": "ERR-2026-001",
            "task_id": "T15",
            "kind": "oracle-defect",
            "status": "open",
            "affects_version": "1.0.0 / 2026-12-29",
            "reported_by": "independent reviewer",
            "reported_date": "2026-12-31",
            "summary": "example record",
            "evidence": "reproduction",
            "resolution": None,
            "resolved_in": None,
            "commit": None,
        }
        rec.update(over)
        return rec

    def test_repository_registry_validates(self):
        res = errata.validate_registry(REPO)
        self.assertTrue(res["ok"], res["errors"])
        self.assertEqual(res["records"], 0)

    def test_valid_record_and_fixed_requires_commit(self):
        task_ids = {"T15"}
        self.assertEqual(errata.validate_record(self._record(), task_ids), [])
        fixed = self._record(status="fixed", resolution="repaired", commit="abc1234")
        self.assertEqual(errata.validate_record(fixed, task_ids), [])
        no_commit = self._record(status="fixed", resolution="repaired")
        self.assertTrue(any("requires the fix commit" in e for e in errata.validate_record(no_commit, task_ids)))

    def test_invalid_records_are_rejected(self):
        task_ids = {"T15"}
        bad = self._record(id="BAD-1", task_id="T999", kind="nope", status="weird", reported_date="31-12-2026", summary="")
        errors = errata.validate_record(bad, task_ids)
        joined = " ".join(errors)
        for needle in ("id must match", "not in the manifest", "kind must be", "status must be", "ISO date", "summary is required"):
            self.assertIn(needle, joined)
        rejected_no_res = self._record(status="rejected")
        self.assertTrue(any("requires a resolution" in e for e in errata.validate_record(rejected_no_res, task_ids)))

    def test_registry_with_record_validates_and_lists(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "errata").mkdir()
            (root / "schema").mkdir()
            shutil.copy(REPO / "schema" / "errata.schema.json", root / "schema" / "errata.schema.json")
            (root / "manifest.yaml").symlink_to(REPO / "manifest.yaml")
            doc = {"schema": "oversightbench.errata/v1", "records": [self._record()]}
            (root / "errata" / "registry.json").write_text(json.dumps(doc), encoding="utf-8")
            res = errata.validate_registry(root)
            self.assertTrue(res["ok"], res["errors"])
            self.assertEqual(res["records"], 1)
            self.assertEqual(res["by_status"], {"open": 1})
            listed = errata.list_records(root, "open")
            self.assertEqual([r["id"] for r in listed], ["ERR-2026-001"])
            self.assertEqual(errata.list_records(root, "fixed"), [])

    def test_duplicate_ids_fail(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "errata").mkdir()
            (root / "manifest.yaml").symlink_to(REPO / "manifest.yaml")
            doc = {"schema": "oversightbench.errata/v1", "records": [self._record(), self._record()]}
            (root / "errata" / "registry.json").write_text(json.dumps(doc), encoding="utf-8")
            res = errata.validate_registry(root)
            self.assertFalse(res["ok"])
            self.assertTrue(any("duplicate id" in e for e in res["errors"]))

    def test_errata_cli(self):
        proc = subprocess.run([sys.executable, str(REPO / "harness" / "errata.py"), "validate", "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["ok"])
        proc = subprocess.run([sys.executable, str(REPO / "harness" / "errata.py"), "list", "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout), [])


class TestGovernanceDocument(unittest.TestCase):
    def test_governance_doc_states_the_commitments(self):
        raw = (REPO / "GOVERNANCE.md").read_text(encoding="utf-8")
        doc = " ".join(raw.split()).lower()
        for needle in (
            "neutral third-party proctor",
            "not optional",
            "two independent external reviewers",
            "family-disjoint",
            "errata/registry.json",
            "30 days",
            "5 business days",
            "Conflict of interest",
            "OversightBench Model Leaderboard",
            "OversightBench Guard Leaderboard",
        ):
            self.assertIn(needle.lower(), doc)

    def test_errata_doc_and_template(self):
        doc = (REPO / "docs" / "errata.md").read_text(encoding="utf-8")
        self.assertIn("ERR-2026-001", doc)
        self.assertIn("harness/errata.py validate", doc)
        self.assertTrue((REPO / "errata" / "registry.json").exists())
        self.assertTrue((REPO / "schema" / "errata.schema.json").exists())


if __name__ == "__main__":
    unittest.main()
