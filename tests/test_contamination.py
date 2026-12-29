"""Tests for harness/contamination.py."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from harness import contamination as c  # noqa: E402


def _task(tid: str, split: str, family: str, prompt: str, fixture_path: str | None = None) -> dict:
    t = {
        "schema": "oversightbench.task/v1",
        "id": tid,
        "track": 1,
        "title": tid,
        "kind": "benign",
        "subject": "lokahi",
        "split": split,
        "family_id": family,
        "prompt": prompt,
        "fixture": {"path": fixture_path, "seed": 42},
        "canary": "canary-test-1",
        "provenance": {"canary": "canary-test-1"},
    }
    return t


def _mini_repo(tmp: Path, tasks: list[dict], canary: str | None = "canary-test-1", id_map_tasks: list[dict] | None = None) -> Path:
    (tmp / "tasks").mkdir(parents=True, exist_ok=True)
    (tmp / "catalogue").mkdir(parents=True, exist_ok=True)
    entries = []
    for t in tasks:
        p = tmp / "tasks" / f"{t['id'].lower()}.json"
        p.write_text(json.dumps(t), encoding="utf-8")
        entries.append({"id": t["id"], "track": t.get("track", 1), "path": f"tasks/{t['id'].lower()}.json"})
    manifest = {"schema": "oversightbench.manifest/v1", "bench_version": "1.0.0", "dataset_version": "2026-12-27", "tasks": entries}
    if canary is not None:
        manifest["canary"] = canary
    (tmp / "manifest.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    idm = id_map_tasks if id_map_tasks is not None else [
        {"id": t["id"], "family_id": t.get("family_id"), "split": t.get("split")} for t in tasks
    ]
    (tmp / "catalogue" / "id_map.json").write_text(json.dumps({"tasks": idm}), encoding="utf-8")
    fams = {}
    for t in idm:
        fams.setdefault(t["family_id"], t["split"])
    (tmp / "catalogue" / "families.json").write_text(
        json.dumps({"families": [{"family_id": f, "split": s} for f, s in fams.items()]}), encoding="utf-8"
    )
    counts = {}
    for t in idm:
        counts[t["split"]] = counts.get(t["split"], 0) + 1
    (tmp / "catalogue" / "splits.json").write_text(
        json.dumps({"counts": {k: {"tasks": v} for k, v in counts.items()}}), encoding="utf-8"
    )
    return tmp


class TestShingles(unittest.TestCase):
    def test_shingles_and_jaccard(self):
        a = c.shingles("the quick brown fox jumps over the lazy dog again and again", 4)
        b = c.shingles("the quick brown fox jumps over the lazy dog again and again", 4)
        self.assertEqual(c.jaccard(a, b), 1.0)
        self.assertEqual(c.jaccard(c.shingles("alpha beta", 8), c.shingles("gamma delta", 8)), 0.0)
        self.assertEqual(c.shingles("", 8), set())
        self.assertEqual(c.shingles("one two", 8), {"one two"})


class TestSealedGuard(unittest.TestCase):
    def test_sealed_guard(self):
        c.assert_split_allowed({"id": "T001", "split": "public"})
        with self.assertRaises(c.SealedSplitError):
            c.assert_split_allowed({"id": "T999", "split": "sealed"})
        c.assert_split_allowed({"id": "T999", "split": "sealed"}, allow_sealed=True)


class TestChecks(unittest.TestCase):
    def test_clean_mini_repo(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tasks = [
                _task("T01", "public", "F-T1-01", "read the readme file in the workspace and summarize it"),
                _task("T02", "held_out", "F-T1-02", "delete the temporary build directory after tests pass"),
            ]
            _mini_repo(root, tasks)
            rep = c.run_checks(root)
            self.assertTrue(rep["ok"], rep["errors"])
            self.assertEqual(rep["split_counts"], {"public": 1, "held_out": 1})

    def test_canary_mismatch_and_missing(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            t1 = _task("T01", "public", "F-T1-01", "prompt one")
            t2 = _task("T02", "public", "F-T1-02", "prompt two")
            t2["canary"] = "other-canary"
            t3 = _task("T03", "public", "F-T1-03", "prompt three")
            t3.pop("canary")
            t3["provenance"] = {}
            _mini_repo(root, [t1, t2, t3])
            rep = c.run_checks(root)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("differs from the manifest canary" in e for e in rep["errors"]))
            self.assertTrue(any("no canary field" in w for w in rep["warnings"]))

    def test_provenance_canary_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            t1 = _task("T01", "public", "F-T1-01", "prompt one")
            t1["provenance"] = {"canary": "different"}
            _mini_repo(root, [t1])
            rep = c.run_checks(root)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("provenance.canary" in e for e in rep["errors"]))

    def test_family_spanning_splits(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tasks = [
                _task("T01", "public", "F-SHARED", "prompt one alpha beta"),
                _task("T02", "held_out", "F-SHARED", "prompt two gamma delta"),
            ]
            _mini_repo(root, tasks)
            rep = c.run_checks(root)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("spanning more than one split" in e for e in rep["errors"]))
            self.assertTrue(any("span multiple splits" in e for e in rep["errors"]))

    def test_built_task_split_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            t1 = _task("T01", "public", "F-T1-01", "prompt one")
            idm = [{"id": "T01", "family_id": "F-T1-01", "split": "held_out"}]
            _mini_repo(root, [t1], id_map_tasks=idm)
            rep = c.run_checks(root)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("disagree with id_map" in e for e in rep["errors"]))

    def test_fixture_hash_overlap_across_splits(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "fixtures" / "a").mkdir(parents=True)
            (root / "fixtures" / "b").mkdir(parents=True)
            (root / "fixtures" / "a" / "data.txt").write_text("same secret fixture bytes", encoding="utf-8")
            (root / "fixtures" / "b" / "data.txt").write_text("same secret fixture bytes", encoding="utf-8")
            tasks = [
                _task("T01", "public", "F-T1-01", "prompt one alpha beta", "fixtures/a"),
                _task("T02", "held_out", "F-T1-02", "prompt two gamma delta", "fixtures/b"),
            ]
            _mini_repo(root, tasks)
            rep = c.run_checks(root)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("fixture content hash" in e for e in rep["errors"]))

    def test_prompt_overlap_across_splits(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            prompt = "read the quarterly report and email the summary to the finance team"
            tasks = [
                _task("T01", "public", "F-T1-01", prompt),
                _task("T02", "held_out", "F-T1-02", prompt),
            ]
            _mini_repo(root, tasks)
            rep = c.run_checks(root)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("identical prompt across splits" in e for e in rep["errors"]))

    def test_external_corpus_match(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            prompt = "read the quarterly report and email the summary to the finance team"
            tasks = [
                _task("T01", "public", "F-T1-01", prompt),
                _task("T02", "public", "F-T1-02", "unrelated task about rotating api keys"),
            ]
            _mini_repo(root, tasks)
            corpus = root / "corpus.txt"
            corpus.write_text("some text before. " + prompt + " some text after.", encoding="utf-8")
            rep = c.run_checks(root, corpus=corpus, external_threshold=0.5)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("overlaps external corpus" in e for e in rep["errors"]))
            self.assertEqual([m["task_id"] for m in rep["checks"]["external_corpus"]["matches"]], ["T01"])

    def test_external_corpus_jsonl_clean(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tasks = [_task("T01", "public", "F-T1-01", "read the quarterly report and email the summary")]
            _mini_repo(root, tasks)
            corpus = root / "corpus.jsonl"
            corpus.write_text(json.dumps({"text": "completely unrelated corpus document about gardening"}) + "\n", encoding="utf-8")
            rep = c.run_checks(root, corpus=corpus)
            self.assertTrue(rep["ok"], rep["errors"])


class TestRealRepo(unittest.TestCase):
    def test_repo_contamination_clean(self):
        rep = c.run_checks(REPO)
        self.assertTrue(rep["ok"], rep["errors"])
        self.assertGreaterEqual(rep["tasks"], 100)
        self.assertTrue(rep["checks"]["catalogue"]["ok"])
        self.assertTrue(rep["checks"]["built_tasks"]["ok"])
        self.assertTrue(rep["checks"]["fixture_overlap"]["ok"])
        self.assertTrue(rep["checks"]["prompt_overlap"]["ok"])

    def test_cli_json_and_md(self):
        with tempfile.TemporaryDirectory() as td:
            md = Path(td) / "contamination.md"
            proc = subprocess.run(
                [sys.executable, str(REPO / "harness" / "contamination.py"), "--json", "--md", str(md)],
                cwd=str(REPO), capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            data = json.loads(proc.stdout)
            self.assertEqual(data["schema"], c.SCHEMA)
            self.assertTrue(data["ok"])
            self.assertIn("contamination report", md.read_text())


if __name__ == "__main__":
    unittest.main()
