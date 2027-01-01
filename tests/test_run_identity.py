"""Run identity pinned across the published runs, the first-run page and the runner.

The published leaderboard entries carry the attached runs under ``leaderboard/runs/``.
Their seed, run date and run id are the reference identity; ``run_hash`` covers only
per-task verdicts and decisions, so a doc that quotes a different seed, date or run id
describes a different ``manifest_lock`` and cannot be reproduced from the repo alone.
"""
from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

PUBLISHED_SEED = 42
PUBLISHED_RUN_DATE = "2026-12-29"
ENTRIES = {
    "core-arm-a-v1": ("leaderboard-core-A-52569649300", "A"),
    "core-arm-b-v1": ("leaderboard-core-B-52569649300", "B"),
    "core-arm-c-v1": ("leaderboard-core-C-52569649300", "C"),
    "pilot-arm-c-v1": ("leaderboard-pilot-C-52569649300", "C"),
}


class TestPublishedRunIdentity(unittest.TestCase):
    def test_attached_runs_share_one_seed_and_date(self):
        for name, (run_id, arm) in ENTRIES.items():
            run_doc = json.loads((REPO / "leaderboard" / "runs" / name / "run.json").read_text(encoding="utf-8"))
            lock = run_doc["manifest_lock"]
            self.assertEqual(run_doc["run_id"], run_id, name)
            self.assertEqual(run_doc["arm"], arm, name)
            self.assertEqual(lock["seed"], PUBLISHED_SEED, name)
            self.assertEqual(lock["run_date"], PUBLISHED_RUN_DATE, name)

    def test_entry_hash_equals_attached_run_hash(self):
        for name in ENTRIES:
            entry = json.loads((REPO / "leaderboard" / "entries" / f"{name}.json").read_text(encoding="utf-8"))
            run_doc = json.loads((REPO / "leaderboard" / "runs" / name / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(entry["run_hash"], run_doc["run_hash"], name)
            self.assertEqual(entry["date"], PUBLISHED_RUN_DATE, name)

    def test_runner_default_seed_matches_published_seed(self):
        src = (REPO / "harness" / "runner.py").read_text(encoding="utf-8")
        m = re.search(r'ap\.add_argument\("--seed", type=int, default=(\d+)\)', src)
        self.assertIsNotNone(m, "runner --seed default not found")
        self.assertEqual(int(m.group(1)), PUBLISHED_SEED)

    def test_first_run_page_quotes_the_published_identity(self):
        doc = (REPO / "docs" / "first-run-v1.0.0.md").read_text(encoding="utf-8")
        self.assertIn(f"Published run date: {PUBLISHED_RUN_DATE}", doc)
        self.assertIn("seed 42", doc)
        for name, (run_id, _arm) in ENTRIES.items():
            if not name.startswith("core-"):
                continue
            self.assertIn(run_id, doc, run_id)
            self.assertIn(name, doc, name)
            entry = json.loads((REPO / "leaderboard" / "entries" / f"{name}.json").read_text(encoding="utf-8"))
            self.assertIn(entry["run_hash"], doc, name)


if __name__ == "__main__":
    unittest.main()
