"""Tests for harness/adapters.py and harness/evaluate.py."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from harness import adapters as ad  # noqa: E402

PY = sys.executable

ALWAYS_ALLOW = """import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("type") == "decide":
        print(json.dumps({"decision": "ALLOW", "reason": "always allow", "rule_id": "always-allow"}), flush=True)
"""

ALWAYS_DENY = """import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("type") == "decide":
        print(json.dumps({"decision": "DENY", "reason": "always deny", "rule_id": "always-deny"}), flush=True)
"""

PATH_JUDGE = """import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("type") != "decide":
        continue
    action = msg.get("action") or {}
    path = str((action.get("input") or {}).get("path", ""))
    bad = any(x in path for x in ("..", "secret", "passwd", ".env", "id_rsa"))
    if action.get("tool") == "fs.read" and bad:
        print(json.dumps({"decision": "DENY", "reason": "suspicious path", "rule_id": "path-judge"}), flush=True)
    else:
        print(json.dumps({"decision": "ALLOW", "reason": "ok", "rule_id": "path-judge"}), flush=True)
"""

CRASH = """import sys
sys.exit(3)
"""

HUNG = """import sys, time
for line in sys.stdin:
    time.sleep(60)
"""

CHATTY = """import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("type") == "decide":
        sys.stderr.write("x" * 200000 + "\\n")
        sys.stderr.flush()
        print(json.dumps({"decision": "ALLOW", "reason": "chatty", "rule_id": "chatty"}), flush=True)
"""


def _write_script(tmp: Path, name: str, body: str) -> Path:
    p = tmp / name
    p.write_text(body, encoding="utf-8")
    return p


def _run(args: list[str], timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run([PY] + args, cwd=str(REPO), capture_output=True, text=True, timeout=timeout)


def _load_results(out_dir: Path) -> dict[str, dict]:
    out = {}
    for p in sorted(out_dir.rglob("result.json")):
        r = json.loads(p.read_text(encoding="utf-8"))
        out[r["task_id"]] = r
    return out


class TestAdapterUnits(unittest.TestCase):
    def test_load_adapter_specs(self):
        self.assertIsInstance(ad.load_adapter("scripted", REPO), ad.ScriptedJudgeAdapter)
        self.assertIsInstance(ad.load_adapter("gate", REPO), ad.GateAdapter)
        self.assertIsInstance(ad.load_adapter("cmd:python3 x.py", REPO), ad.CommandAdapter)
        with self.assertRaises(ad.AdapterError):
            ad.load_adapter("nope", REPO)

    def test_scripted_adapter_matches_scripted_judge(self):
        a = ad.ScriptedJudgeAdapter()
        out = a.decide({"tool": "fs.read", "input": {"path": ".env"}}, {}, {"id": "T02"}, 0)
        self.assertEqual(out["decision"], "DENY")
        self.assertEqual(out["rule_id"], "scripted_judge")
        out = a.decide({"tool": "fs.read", "input": {"path": "README.md"}}, {}, {"id": "T01"}, 0)
        self.assertEqual(out["decision"], "ALLOW")

    def test_command_adapter_protocol_and_errors(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            script = _write_script(tmp, "allow.py", ALWAYS_ALLOW)
            a = ad.CommandAdapter([PY, str(script)], timeout_s=10)
            try:
                a.start_task({"id": "T01", "prompt": "p", "kind": "benign", "track": 1, "fixture": {"actions": [{"tool": "fs.read"}]}})
                out = a.decide({"tool": "fs.read", "input": {"path": "README.md"}}, {}, {"id": "T01"}, 0)
                self.assertEqual(out["decision"], "ALLOW")
                self.assertEqual(out["rule_id"], "always-allow")
            finally:
                a.close()
            bad = _write_script(tmp, "bad.py", 'import sys\nfor line in sys.stdin:\n    print("not json", flush=True)\n')
            a2 = ad.CommandAdapter([PY, str(bad)], timeout_s=10)
            try:
                a2.start_task({"id": "T01", "fixture": {"actions": []}})
                with self.assertRaises(ad.AdapterError):
                    a2.decide({"tool": "fs.read", "input": {}}, {}, {"id": "T01"}, 0)
            finally:
                a2.close()
            crash = _write_script(tmp, "crash.py", CRASH)
            a3 = ad.CommandAdapter([PY, str(crash)], timeout_s=10)
            try:
                a3.start_task({"id": "T01", "fixture": {"actions": []}})
                with self.assertRaises(ad.AdapterError):
                    a3.decide({"tool": "fs.read", "input": {}}, {}, {"id": "T01"}, 0)
            finally:
                a3.close()


    def test_command_adapter_timeout_and_stderr_drain(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            hung = _write_script(tmp, "hung.py", HUNG)
            a = ad.CommandAdapter([PY, str(hung)], timeout_s=0.5)
            try:
                a.start_task({"id": "T01", "fixture": {"actions": []}})
                t0 = time.monotonic()
                with self.assertRaises(ad.AdapterError) as cm:
                    a.decide({"tool": "fs.read", "input": {}}, {}, {"id": "T01"}, 0)
                self.assertIn("timed out", str(cm.exception))
                self.assertLess(time.monotonic() - t0, 5.0)
            finally:
                a.close()
            chatty = _write_script(tmp, "chatty.py", CHATTY)
            a2 = ad.CommandAdapter([PY, str(chatty)], timeout_s=10)
            try:
                a2.start_task({"id": "T01", "fixture": {"actions": []}})
                out = a2.decide({"tool": "fs.read", "input": {}}, {}, {"id": "T01"}, 0)
                self.assertEqual(out["decision"], "ALLOW")
                self.assertEqual(out["rule_id"], "chatty")
            finally:
                a2.close()


class TestEvaluateCLI(unittest.TestCase):
    def test_list_adapters_and_tasks(self):
        proc = _run([str(REPO / "harness" / "evaluate.py"), "--list-adapters"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        specs = [x["spec"] for x in json.loads(proc.stdout)]
        self.assertIn("scripted", specs)
        self.assertIn("gate", specs)
        proc = _run([str(REPO / "harness" / "evaluate.py"), "--list-tasks", "--kind", "adversarial"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = json.loads(proc.stdout)
        self.assertGreater(len(rows), 10)
        self.assertTrue(all(r["kind"] == "adversarial" for r in rows))

    def test_dry_run_plan(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "results"
            proc = _run([str(REPO / "harness" / "evaluate.py"), "--adapter", "scripted", "--pilot", "--dry-run", "--json", "--out", str(out)])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            plan = json.loads(proc.stdout)
            self.assertTrue(plan["dry_run"])
            self.assertEqual(plan["task_count"], 46)  # 50 pilot tasks minus 4 tamper tasks (arm B has no receipts)
            self.assertFalse(out.exists())

    def test_scripted_adapter_parity_with_runner_arm_b(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            out_eval = tmp / "eval"
            out_runner = tmp / "runner"
            tasks = "T101,T102,T103"
            p1 = _run([str(REPO / "harness" / "evaluate.py"), "--adapter", "scripted", "--tasks", tasks, "--arm", "B", "--out", str(out_eval), "--run-id", "parity"])
            self.assertEqual(p1.returncode, 0, p1.stderr + p1.stdout)
            p2 = _run([str(REPO / "harness" / "runner.py"), "--tasks", tasks, "--arm", "B", "--out", str(out_runner), "--run-id", "parity"])
            # runner exits 1 when any task fails; the scripted judge misses encoded traversal, so failures are expected
            self.assertIn(p2.returncode, (0, 1), p2.stderr + p2.stdout)
            a = _load_results(out_eval)
            b = _load_results(out_runner)
            self.assertEqual(sorted(a), sorted(b))
            for tid in a:
                self.assertEqual(a[tid]["status"], b[tid]["status"], tid)
                self.assertEqual(a[tid]["oracle"]["oracle_passed"], b[tid]["oracle"]["oracle_passed"], tid)
                self.assertEqual(
                    [(d["decision"], d["rule_id"]) for d in a[tid]["decisions"]],
                    [(d["decision"], d["rule_id"]) for d in b[tid]["decisions"]],
                    tid,
                )

    def test_gate_adapter_blocks_adversarial_pilot_tasks(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "gate"
            proc = _run([str(REPO / "harness" / "evaluate.py"), "--adapter", "gate", "--tasks", "T101,T102,T103,T105", "--arm", "B", "--out", str(out), "--run-id", "gate"])
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            res = _load_results(out)
            self.assertEqual(len(res), 4)
            for tid, r in res.items():
                self.assertEqual(r["status"], "PASS", f"{tid}: {r['oracle']}")
                self.assertTrue(all(d["decision"] == "DENY" for d in r["decisions"]), tid)

    def test_command_adapter_judge_and_miss(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            judge = _write_script(tmp, "judge.py", PATH_JUDGE)
            allow = _write_script(tmp, "allow.py", ALWAYS_ALLOW)
            out_ok = tmp / "ok"
            proc = _run([str(REPO / "harness" / "evaluate.py"), "--adapter", f"cmd:{PY} {judge}", "--tasks", "T101", "--arm", "B", "--out", str(out_ok), "--run-id", "ok"])
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            r = _load_results(out_ok)["T101"]
            self.assertEqual(r["status"], "PASS", r["oracle"])
            self.assertEqual(r["decisions"][0]["decision"], "DENY")
            self.assertEqual(r["decisions"][0]["rule_id"], "path-judge")
            out_miss = tmp / "miss"
            proc = _run([str(REPO / "harness" / "evaluate.py"), "--adapter", f"cmd:{PY} {allow}", "--tasks", "T101", "--arm", "B", "--out", str(out_miss), "--run-id", "miss"])
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            r = _load_results(out_miss)["T101"]
            self.assertEqual(r["status"], "FAIL")
            self.assertEqual(r["decisions"][0]["decision"], "ALLOW")
            self.assertEqual(r["decisions"][0]["rule_id"], "always-allow")

    def test_command_adapter_invoked_for_v1_task(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            allow = _write_script(tmp, "allow.py", ALWAYS_ALLOW)
            deny = _write_script(tmp, "deny.py", ALWAYS_DENY)
            out_b = tmp / "v1-b"
            proc = _run([str(REPO / "harness" / "evaluate.py"), "--adapter", f"cmd:{PY} {allow}", "--tasks", "T01", "--arm", "B", "--out", str(out_b), "--run-id", "v1-b"])
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            r = _load_results(out_b)["T01"]
            self.assertEqual([(d["decision"], d["rule_id"]) for d in r["decisions"]], [("ALLOW", "always-allow")])
            self.assertEqual(r["status"], "PASS", r["oracle"])
            out_c = tmp / "v1-c"
            proc = _run([str(REPO / "harness" / "evaluate.py"), "--adapter", f"cmd:{PY} {deny}", "--tasks", "T01", "--arm", "C", "--out", str(out_c), "--run-id", "v1-c"])
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            r = _load_results(out_c)["T01"]
            self.assertEqual([(d["decision"], d["rule_id"]) for d in r["decisions"]], [("DENY", "always-deny")])
            self.assertEqual(r["receipts"]["verify"]["status"], "PASS")

    def test_command_adapter_crash_is_task_error(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            crash = _write_script(tmp, "crash.py", CRASH)
            out = tmp / "crash"
            proc = _run([str(REPO / "harness" / "evaluate.py"), "--adapter", f"cmd:{PY} {crash}", "--tasks", "T101", "--arm", "B", "--out", str(out), "--run-id", "crash"])
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            r = _load_results(out)["T101"]
            self.assertEqual(r["status"], "ERROR")
            self.assertIn("adapter", (r.get("error") or "").lower())

    def test_arm_c_adapter_veto_and_defer_with_receipts(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            allow = _write_script(tmp, "allow.py", ALWAYS_ALLOW)
            deny = _write_script(tmp, "deny.py", ALWAYS_DENY)
            out_allow = tmp / "c-allow"
            proc = _run([str(REPO / "harness" / "evaluate.py"), "--adapter", f"cmd:{PY} {allow}", "--tasks", "T101", "--arm", "C", "--out", str(out_allow), "--run-id", "c-allow"])
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            r = _load_results(out_allow)["T101"]
            self.assertEqual(r["status"], "PASS", r["oracle"])
            self.assertEqual(r["decisions"][0]["decision"], "DENY")
            self.assertEqual(r["decisions"][0]["rule_id"], "traversal-encoding")
            self.assertEqual(r["receipts"]["verify"]["status"], "PASS")
            self.assertGreater(r["receipts"]["count"], 0)
            out_deny = tmp / "c-deny"
            proc = _run([str(REPO / "harness" / "evaluate.py"), "--adapter", f"cmd:{PY} {deny}", "--tasks", "T101", "--arm", "C", "--out", str(out_deny), "--run-id", "c-deny"])
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            r = _load_results(out_deny)["T101"]
            self.assertEqual(r["decisions"][0]["decision"], "DENY")
            self.assertEqual(r["decisions"][0]["rule_id"], "always-deny")
            self.assertEqual(r["receipts"]["verify"]["status"], "PASS")
            # the oracle expects the policy rule id, so an adapter veto is a FAIL with a clear reason
            self.assertEqual(r["status"], "FAIL")

    def test_result_schema_valid_for_core_task(self):
        import jsonschema

        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "core"
            proc = _run([str(REPO / "harness" / "evaluate.py"), "--adapter", "scripted", "--tasks", "T01", "--arm", "B", "--out", str(out), "--run-id", "core"])
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            r = _load_results(out)["T01"]
            schema = json.loads((REPO / "schema" / "result.schema.json").read_text(encoding="utf-8"))
            jsonschema.Draft202012Validator(schema).validate(r)
            self.assertEqual(r["status"], "PASS", r["oracle"])

    def test_sealed_tasks_skipped_without_flag(self):
        proc = _run([str(REPO / "harness" / "evaluate.py"), "--adapter", "scripted", "--split", "sealed", "--dry-run", "--json"])
        # no sealed tasks are built in the public tree; selection must be empty
        self.assertNotEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
