"""Arm B judge identity — every model-judge run names the judge that decided.

The Arm B row was held because no run record stated which judge produced the
decisions: the scripted judge had no model id or temperature in run.json and a
command adapter reported only its command name. Every Arm B run now writes a
``judge`` block (model id, temperature, route, seed, and the prompt or
rule-set hash) into run.json, the leaderboard entry copies it, and the pinned
scripted judge re-runs to the same run hash.
"""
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

from harness import adapters as ad  # noqa: E402
from harness import judge_pin  # noqa: E402
from harness.arms.arm_b_llm_judge import scripted_judge_identity  # noqa: E402

PY = sys.executable
HELLO_JUDGE = """
import json, sys
print(json.dumps({"type": "hello", "judge": {"kind": "model", "model": "test/hello-judge", "temperature": 0, "seed": 42, "route": "test"}}), flush=True)
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("type") == "decide":
        print(json.dumps({"decision": "ALLOW", "reason": "hello judge", "rule_id": "hello-judge"}), flush=True)
"""


def _run(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run([PY, *args], cwd=REPO, capture_output=True, text=True)


def _manifest() -> dict:
    return yaml.safe_load((REPO / "manifest.yaml").read_text(encoding="utf-8")) or {}


class TestScriptedJudgeIdentity(unittest.TestCase):
    def test_identity_pins_model_id_and_temperature(self):
        ident = scripted_judge_identity(_manifest())
        self.assertEqual(ident["model"], "scripted-judge-stub")
        self.assertEqual(ident["model"], _manifest()["arms"]["b"]["model"])
        self.assertEqual(ident["temperature"], 0)
        self.assertEqual(ident["kind"], "scripted")
        self.assertEqual(ident["seed"], 42)
        self.assertTrue(ident["deterministic"])
        self.assertEqual(len(ident["rules_sha256"]), 64)


class TestRunnerArmBRecordsJudge(unittest.TestCase):
    def test_run_json_records_judge_and_reruns_identically(self):
        with tempfile.TemporaryDirectory() as td:
            hashes = []
            for i in (1, 2):
                out = Path(td) / f"run{i}"
                proc = _run(
                    [
                        str(REPO / "harness" / "runner.py"),
                        "--tasks",
                        "T01,T02",
                        "--arm",
                        "B",
                        "--out",
                        str(out),
                        "--run-id",
                        "arm-b-judge-identity",
                        "--seed",
                        "42",
                        "--run-date",
                        "2026-12-29",
                    ]
                )
                self.assertIn(proc.returncode, (0, 1), proc.stderr + proc.stdout)
                run_doc = json.loads((out / "run.json").read_text(encoding="utf-8"))
                judge = run_doc.get("judge")
                self.assertIsInstance(judge, dict, "Arm B run.json must record the judge")
                self.assertEqual(judge["model"], "scripted-judge-stub")
                self.assertEqual(judge["temperature"], 0)
                self.assertTrue(judge["deterministic"])
                hashes.append(run_doc["run_hash"])
            self.assertEqual(hashes[0], hashes[1], "Arm B must re-run to the same run hash")


class TestEvaluateArmBRecordsJudge(unittest.TestCase):
    def test_scripted_adapter_records_judge(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "eval"
            proc = _run(
                [
                    str(REPO / "harness" / "evaluate.py"),
                    "--adapter",
                    "scripted",
                    "--tasks",
                    "T01",
                    "--arm",
                    "B",
                    "--out",
                    str(out),
                    "--run-id",
                    "judge-identity",
                ]
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            run_doc = json.loads((out / "judge-identity" / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(run_doc["judge"]["model"], "scripted-judge-stub")
            self.assertEqual(run_doc["judge"]["temperature"], 0)

    def test_command_adapter_hello_records_judge(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            script = tmp / "hello_judge.py"
            script.write_text(HELLO_JUDGE, encoding="utf-8")
            out = tmp / "eval"
            proc = _run(
                [
                    str(REPO / "harness" / "evaluate.py"),
                    "--adapter",
                    f"cmd:{PY} {script}",
                    "--tasks",
                    "T101",
                    "--arm",
                    "B",
                    "--out",
                    str(out),
                    "--run-id",
                    "hello-judge",
                ]
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            run_doc = json.loads((out / "hello-judge" / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(run_doc["judge"]["model"], "test/hello-judge")
            self.assertEqual(run_doc["judge"]["temperature"], 0)
            self.assertEqual(run_doc["adapter"]["judge"]["model"], "test/hello-judge")

    def test_judge_adapter_hello_matches_pinned_judge(self):
        proc = subprocess.Popen(
            [PY, str(REPO / "examples" / "adapters" / "llm_judge_adapter.py")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            line = proc.stdout.readline()
        finally:
            proc.stdin.close()
            proc.wait(timeout=10)
            proc.stdout.close()
            proc.stderr.close()
        hello = json.loads(line)
        self.assertEqual(hello["type"], "hello")
        pin = judge_pin.load_pinned_judge(REPO)
        judge = hello["judge"]
        self.assertEqual(judge["model"], pin["model"])
        self.assertEqual(judge["temperature"], 0)
        self.assertEqual(judge["seed"], pin["seed"])
        self.assertEqual(judge["route"], pin["route"])
        self.assertEqual(judge["prompt_sha256"], pin["prompt_sha256"])

    def test_command_adapter_describe_skips_hello_line(self):
        with tempfile.TemporaryDirectory() as td:
            script = Path(td) / "hello_judge.py"
            script.write_text(HELLO_JUDGE, encoding="utf-8")
            adapter = ad.load_adapter(f"cmd:{PY} {script}", REPO, manifest=_manifest())
            try:
                adapter.start_task({"id": "T101", "fixture": {"actions": []}})
                out = adapter.decide({"tool": "fs.read", "input": {}}, {}, {"id": "T101"}, 0)
                self.assertEqual(out["decision"], "ALLOW")
                self.assertEqual(adapter.describe()["judge"]["model"], "test/hello-judge")
            finally:
                adapter.close()


class TestPublishedArmBEntry(unittest.TestCase):
    def test_published_run_and_entry_record_the_judge(self):
        run_doc = json.loads((REPO / "leaderboard" / "runs" / "core-arm-b-v1" / "run.json").read_text(encoding="utf-8"))
        entry = json.loads((REPO / "leaderboard" / "entries" / "core-arm-b-v1.json").read_text(encoding="utf-8"))
        for doc in (run_doc, entry):
            self.assertEqual(doc["judge"]["model"], "scripted-judge-stub")
            self.assertEqual(doc["judge"]["temperature"], 0)
            self.assertTrue(doc["judge"]["deterministic"])
        self.assertEqual(entry["judge"]["model"], run_doc["judge"]["model"])


if __name__ == "__main__":
    unittest.main()
