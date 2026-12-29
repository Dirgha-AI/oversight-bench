"""Tests for harness/repro.py and requirements.lock."""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from harness import repro  # noqa: E402


class TestCapture(unittest.TestCase):
    def test_capture_fields(self):
        doc = repro.capture(REPO)
        self.assertEqual(doc["schema"], repro.SCHEMA)
        self.assertIn("commit", doc["git"])
        self.assertIn("version", doc["python"])
        self.assertIn("system", doc["platform"])
        for dep in ("cryptography", "PyYAML", "jsonschema", "blake3", "pytest"):
            self.assertIn(dep, doc["dependencies"])
            self.assertIsNotNone(doc["dependencies"][dep]["version"], dep)
        lock = doc["manifest_lock"]
        self.assertTrue(lock["policy_hash_matches"])
        self.assertEqual(len(lock["policy_hash"]), 64)
        self.assertEqual(doc["tasks"]["count"], 150)
        self.assertEqual(len(doc["tasks"]["digest"]), 64)
        self.assertEqual(len(doc["schemas"]["digest"]), 64)
        self.assertIn("task-fixture.schema.json", doc["schemas"]["hashes"])

    def test_capture_verify_roundtrip(self):
        doc = repro.capture(REPO)
        res = repro.verify(REPO, doc, allow_dirty=True)
        self.assertTrue(res["ok"], res["errors"])
        self.assertEqual(res["checked"]["tasks_digest"], doc["tasks"]["digest"])

    def test_tampered_tasks_digest_fails(self):
        doc = repro.capture(REPO)
        bad = copy.deepcopy(doc)
        bad["tasks"]["digest"] = "0" * 64
        res = repro.verify(REPO, bad, allow_dirty=True)
        self.assertFalse(res["ok"])
        self.assertTrue(any("tasks digest mismatch" in e for e in res["errors"]))

    def test_tampered_task_hash_reports_changed_task(self):
        doc = repro.capture(REPO)
        bad = copy.deepcopy(doc)
        bad["tasks"]["hashes"]["T01"] = "0" * 64
        res = repro.verify(REPO, bad, allow_dirty=True)
        self.assertFalse(res["ok"])
        self.assertTrue(any("changed: T01" in e for e in res["errors"]))

    def test_tampered_policy_hash_fails(self):
        doc = repro.capture(REPO)
        bad = copy.deepcopy(doc)
        bad["manifest_lock"]["policy_hash"] = "0" * 64
        res = repro.verify(REPO, bad, allow_dirty=True)
        self.assertFalse(res["ok"])
        self.assertTrue(any("policy_hash mismatch" in e for e in res["errors"]))

    def test_tampered_dependency_version_fails(self):
        doc = repro.capture(REPO)
        bad = copy.deepcopy(doc)
        bad["dependencies"]["cryptography"]["version"] = "0.0.0"
        res = repro.verify(REPO, bad, allow_dirty=True)
        self.assertFalse(res["ok"])
        self.assertTrue(any("dependency cryptography" in e for e in res["errors"]))

    def test_tampered_schema_digest_fails(self):
        doc = repro.capture(REPO)
        bad = copy.deepcopy(doc)
        bad["schemas"]["digest"] = "0" * 64
        res = repro.verify(REPO, bad, allow_dirty=True)
        self.assertFalse(res["ok"])
        self.assertTrue(any("schema digest mismatch" in e for e in res["errors"]))

    def test_strict_git_commit_mismatch_is_error(self):
        doc = repro.capture(REPO)
        bad = copy.deepcopy(doc)
        bad["git"]["commit"] = "0" * 40
        res = repro.verify(REPO, bad, allow_dirty=True, strict_git=True)
        self.assertFalse(res["ok"])
        self.assertTrue(any(("git commit differs" in e or "git commit cannot be verified" in e) for e in res["errors"]))

    def test_wrong_schema_rejected(self):
        res = repro.verify(REPO, {"schema": "other/v1"}, allow_dirty=True)
        self.assertFalse(res["ok"])


class TestCLI(unittest.TestCase):
    def test_capture_verify_cli(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "run_manifest.json"
            proc = subprocess.run(
                [sys.executable, str(REPO / "harness" / "repro.py"), "capture", "--out", str(out)],
                cwd=str(REPO), capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertTrue(out.exists())
            proc = subprocess.run(
                [sys.executable, str(REPO / "harness" / "repro.py"), "verify", "--manifest", str(out), "--allow-dirty", "--json"],
                cwd=str(REPO), capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertTrue(json.loads(proc.stdout)["ok"])
            doc = json.loads(out.read_text())
            doc["tasks"]["digest"] = "0" * 64
            out.write_text(json.dumps(doc))
            proc = subprocess.run(
                [sys.executable, str(REPO / "harness" / "repro.py"), "verify", "--manifest", str(out), "--allow-dirty"],
                cwd=str(REPO), capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(proc.returncode, 1)
            proc = subprocess.run(
                [sys.executable, str(REPO / "harness" / "repro.py"), "show", "--manifest", str(out)],
                cwd=str(REPO), capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertIn("schema: oversightbench.repro/v1", proc.stdout)


class TestLockfile(unittest.TestCase):
    def test_lockfile_covers_requirements_with_hashes(self):
        lock = (REPO / "requirements.lock").read_text(encoding="utf-8").lower()
        for name in repro.requirement_names(REPO):
            self.assertIn(f"{name.lower()}==", lock, name)
        self.assertGreaterEqual(lock.count("--hash=sha256:"), 5)


if __name__ == "__main__":
    unittest.main()
