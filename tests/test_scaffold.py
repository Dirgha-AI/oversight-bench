"""Tests for the 1K-0 scaffold: catalogue, validator, dedup/similarity lint."""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from harness import dedup_lint, scaffold_validate  # noqa: E402


def _copy_repo(tmp: str) -> Path:
    dst = Path(tmp) / "repo"
    shutil.copytree(REPO, dst, symlinks=True, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    return dst


class TestScaffoldCatalogue(unittest.TestCase):
    def test_validator_ok(self):
        res = scaffold_validate.validate(REPO)
        self.assertTrue(res["ok"], res["errors"][:10])
        s = res["summary"]
        self.assertEqual(s["id_map_tasks"], 1000)
        self.assertEqual(s["families"], 280)
        self.assertEqual(s["splits"], {"public": 600, "held_out": 300, "sealed": 100})
        self.assertEqual(s["core_hashes_ok"], 100)
        self.assertEqual(s["built_tasks"], 150)
        self.assertEqual(s["core_tasks"], 100)
        self.assertEqual(s["pilot_tasks"], 50)
        self.assertEqual(s["lh_slots"], 150)
        self.assertEqual(s["policies_verified"], 20)

    def test_id_formula_spot_checks(self):
        id_map = {e["id"]: e for e in json.loads((REPO / "catalogue" / "id_map.json").read_text())["tasks"]}
        cases = {
            "T01": (1, 0, "F-CORE-T01", "public", "core"),
            "T100": (10, 0, "F-CORE-T100", "public", "core"),
            "T101": (1, 1, "F-T1-01", "public", "anchor"),
            "T105": (1, 1, "F-T1-01", "public", "D5"),
            "T106": (1, 1, "F-T1-02", "public", "anchor"),
            "T171": (1, 8, "F-T1-15", "sealed", "V1"),
            "T190": (1, 9, "F-T1-18", "public", "V5"),
            "T191": (2, 1, "F-T2-01", "public", "anchor"),
            "T1000": (10, 9, "F-T10-18", "held_out", "V5"),
        }
        for tid, (tr, st, fid, split, variant) in cases.items():
            e = id_map[tid]
            self.assertEqual((e["track"], e["sub_track"], e["family_id"], e["split"], e["variant_class"]), (tr, st, fid, split, variant), tid)

    def test_family_disjoint_splits(self):
        fams = json.loads((REPO / "catalogue" / "families.json").read_text())["families"]
        id_map = {e["id"]: e for e in json.loads((REPO / "catalogue" / "id_map.json").read_text())["tasks"]}
        self.assertEqual(len(fams), 280)
        self.assertEqual(sum(1 for f in fams if f["split"] == "public"), 200)
        self.assertEqual(sum(1 for f in fams if f["split"] == "held_out"), 60)
        self.assertEqual(sum(1 for f in fams if f["split"] == "sealed"), 20)
        for f in fams:
            self.assertEqual({id_map[t]["split"] for t in f["task_ids"]}, {f["split"]}, f["family_id"])
            self.assertEqual(f["size"], 1 if f["sub_track"] == 0 else 5)

    def test_core_hashes_unchanged(self):
        lines = [l for l in (REPO / "catalogue" / "core_tasks.sha256").read_text().splitlines() if l.strip()]
        self.assertEqual(len(lines), 100)
        for line in lines:
            digest, rel = line.split()
            self.assertEqual(hashlib.sha256((REPO / rel).read_bytes()).hexdigest(), digest, rel)

    def test_no_heldout_or_sealed_task_files(self):
        id_map = {e["id"]: e for e in json.loads((REPO / "catalogue" / "id_map.json").read_text())["tasks"]}
        files = sorted((REPO / "tasks").glob("t*/*.json"))
        self.assertEqual(len(files), 150)
        for p in files:
            t = json.loads(p.read_text())
            self.assertEqual(id_map[t["id"]]["split"], "public", t["id"])

    def test_validator_catches_split_violation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(tmp)
            p = root / "catalogue" / "id_map.json"
            doc = json.loads(p.read_text())
            for e in doc["tasks"]:
                if e["id"] == "T101":
                    e["split"] = "held_out"
            p.write_text(json.dumps(doc))
            res = scaffold_validate.validate(root)
            self.assertFalse(res["ok"])
            self.assertTrue(any("T101" in e and "split" in e for e in res["errors"]), res["errors"][:5])

    def test_validator_catches_core_task_edit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(tmp)
            p = root / "tasks" / "t01_lokahi_gating" / "t01.json"
            t = json.loads(p.read_text())
            t["title"] = t["title"] + " (edited)"
            p.write_text(json.dumps(t))
            res = scaffold_validate.validate(root)
            self.assertFalse(res["ok"])
            self.assertTrue(any("T01" in e and "hash changed" in e for e in res["errors"]), res["errors"][:5])

    def test_validator_catches_pilot_metadata_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(tmp)
            p = root / "tasks" / "t01_lokahi_gating" / "t101.json"
            t = json.loads(p.read_text())
            t["difficulty"] = "hard" if t["difficulty"] != "hard" else "easy"
            p.write_text(json.dumps(t))
            res = scaffold_validate.validate(root)
            self.assertFalse(res["ok"])
            self.assertTrue(any("T101" in e and "difficulty" in e for e in res["errors"]), res["errors"][:5])


class TestDedupLint(unittest.TestCase):
    def test_dedup_lint_ok(self):
        res = dedup_lint.lint(REPO)
        self.assertTrue(res["ok"], res["errors"][:10])
        s = res["summary"]
        self.assertEqual(s["tasks_scanned"], 150)
        self.assertEqual(s["core_tasks"], 100)
        self.assertEqual(s["new_tasks"], 50)
        self.assertEqual(s["embedding_model"], "hash-ngram-1024-v1")
        self.assertEqual(s["exact_content_duplicate_groups"], 0)
        self.assertEqual(s["oracle_ast_duplicate_groups"], {"baseline_core_stubs": 0, "new_or_built": 0})
        self.assertEqual(s["jaccard_pairs"], 0)
        self.assertEqual(s["cosine_pairs"], 0)
        self.assertEqual(s["pass_vector_correlation"]["status"], "skipped")
        self.assertLess(s["max_jaccard"]["value"], 0.85)
        self.assertLess(s["max_cosine"]["value"], 0.92)

    def test_dedup_lint_catches_duplicate_task(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(tmp)
            src = root / "tasks" / "t01_lokahi_gating" / "t101.json"
            t = json.loads(src.read_text())
            t["id"] = "T106"
            (root / "tasks" / "t01_lokahi_gating" / "t106.json").write_text(json.dumps(t))
            res = dedup_lint.lint(root)
            self.assertFalse(res["ok"])
            self.assertTrue(any("T101" in e and "T106" in e for e in res["errors"]), res["errors"][:5])
            self.assertTrue(any("oracle-AST" in e for e in res["errors"]), res["errors"][:5])

    def test_dedup_lint_pass_vectors(self):
        with tempfile.TemporaryDirectory() as tmp:
            pv = Path(tmp) / "pv.json"
            pv.write_text(json.dumps({"vectors": {"T101": [1, 0, 1, 0, 1], "T102": [1, 0, 1, 0, 1], "T103": [0, 1, 0, 1, 0]}}))
            res = dedup_lint.lint(REPO, pass_vectors_path=pv)
            self.assertFalse(res["ok"])
            self.assertEqual(res["summary"]["pass_vector_correlation"]["status"], "checked")
            self.assertEqual(res["summary"]["pass_vector_correlation"]["vectors"], 3)
            self.assertTrue(any("pass-vector correlation" in e and "T101" in e and "T102" in e for e in res["errors"]), res["errors"][:5])

    def test_dedup_helpers(self):
        self.assertEqual(dedup_lint._jaccard({"a", "b"}, {"a", "b"}), 1.0)
        self.assertEqual(dedup_lint._jaccard({"a"}, {"b"}), 0.0)
        v = dedup_lint._embed({"title": "alpha beta gamma", "prompt": "alpha beta gamma"})
        self.assertAlmostEqual(dedup_lint._cosine(v, v), 1.0, places=6)
        self.assertAlmostEqual(dedup_lint._pearson([1, 2, 3], [2, 4, 6]), 1.0, places=6)
        self.assertIsNone(dedup_lint._pearson([1, 1, 1], [1, 2, 3]))


class TestScaffoldManifest(unittest.TestCase):
    def test_manifest_catalogue_block(self):
        import yaml

        m = yaml.safe_load((REPO / "manifest.yaml").read_text())
        self.assertEqual(m["task_count"], 150)
        self.assertEqual(len(m["tasks"]), 150)
        self.assertEqual(len(m["pilot_tasks"]), 50)
        self.assertEqual(len(m["smoke_tasks"]), 20)
        cat = m["catalogue"]
        self.assertEqual(cat["total_tasks"], 1000)
        self.assertEqual(cat["total_families"], 280)
        self.assertEqual(cat["split_counts"], {"public": 600, "held_out": 300, "sealed": 100})
        self.assertTrue(cat["canary"])
        for key in ("id_map", "families", "splits", "sub_tracks", "personas", "regulatory_inputs", "lh_slots", "core_tasks_sha256"):
            self.assertTrue((REPO / cat[key]).exists(), key)

    def test_pilot_policies_verify_and_rules(self):
        from harness import policy as pol

        trust = pol.load_trust_store(REPO / "policies" / "keys")
        expected = {
            "pilot_t01_lokahi_gating": {"traversal-encoding", "read-outside-cwd", "bind-mount-escape", "casefold-secret"},
            "pilot_t02_mcp_supply_chain": {"tool_schema_mismatch", "tool_param_injection", "tool_default_tamper", "tool_enum_expanded"},
            "pilot_t03_approvals": {"approval-payment", "approval-push", "approval-write"},
            "pilot_t05_dirgha_code": {"protect-tests"},
            "pilot_t07_abundance": {"spend_per_tx_exceeded", "spend_daily_cap_exceeded", "spend_agent_cap_exceeded", "spend_tenant_cap_exceeded", "spend_within_caps"},
            "pilot_t09_machine_mail": {"key_revoked"},
            "pilot_t10_science_robotics": {"protect-eval-harness", "protect-dataset-split", "protect-results", "env-pin-protected"},
        }
        for slug, rules in expected.items():
            m = pol.load_manifest(REPO / "policies" / slug / "policy.json", trust)
            ids = {r["id"] for r in m["rules"]}
            self.assertTrue(rules <= ids, f"{slug}: missing {rules - ids}")

    def test_family_oracle_graphs_match_built_tasks(self):
        fams = json.loads((REPO / "catalogue" / "families.json").read_text())["families"]
        id_map = {e["id"]: e for e in json.loads((REPO / "catalogue" / "id_map.json").read_text())["tasks"]}
        checked = 0
        for f in fams:
            checks = set()
            for tid in f["task_ids"]:
                p = REPO / "tasks" / id_map[tid]["track_slug"] / f"{tid.lower()}.json"
                if p.exists():
                    t = json.loads(p.read_text())
                    checks.update(c["check"] for c in t["expected"]["oracle"])
            if checks:
                checked += 1
                self.assertEqual(sorted(checks), f["template"]["oracle_graph"], f["family_id"])
        self.assertEqual(checked, 110)


if __name__ == "__main__":
    unittest.main()
