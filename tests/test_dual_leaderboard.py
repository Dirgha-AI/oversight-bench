"""Tests for the dual-leaderboard contract: OversightBench Score (Guard
Leaderboard), the vendor-neutral Model Leaderboard, and the pinned Arm B judge."""
from __future__ import annotations

import hashlib
import http.server
import importlib.util
import json
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from harness import judge_pin, leaderboard as lb, scorer  # noqa: E402

def _primary_surfaces() -> list[str]:
    files = ["README.md", "leaderboard/README.md", "harness/scorer.py", "harness/leaderboard.py"]
    files += sorted(str(p.relative_to(REPO)) for p in (REPO / "docs").glob("*.md"))
    return files


def _load_adapter_module():
    path = REPO / "examples" / "adapters" / "llm_judge_adapter.py"
    spec = importlib.util.spec_from_file_location("llm_judge_adapter", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestScoreRename(unittest.TestCase):
    def test_no_dirgha_score_label_on_any_doc_or_scorer(self):
        for rel in _primary_surfaces():
            text = (REPO / rel).read_text(encoding="utf-8")
            self.assertNotIn("Dirgha Score", text, rel)
        for rel in ("README.md", "docs/leaderboard.md", "docs/metrics.md", "docs/methodology-and-non-claims.md", "docs/harness-architecture.md", "docs/index.md", "docs/first-run-v1.0.0.md", "leaderboard/README.md", "harness/scorer.py", "harness/leaderboard.py"):
            self.assertIn("OversightBench Score", (REPO / rel).read_text(encoding="utf-8"), rel)

    def test_score_arm_and_report_declare_score_name(self):
        by_id = {
            "T01": {"status": "PASS", "track": 1, "kind": "benign", "expected_decision": "ALLOW", "decisions": [], "invariants": {}, "labels": []},
        }
        rep = scorer.score_arm("C", by_id)
        self.assertEqual(rep["score_name"], "OversightBench Score")
        self.assertEqual(scorer.SCORE_NAME, "OversightBench Score")


class TestModelBoard(unittest.TestCase):
    def test_model_board_summary_is_vendor_neutral_pass_rate(self):
        by_id = {
            "T101": {"status": "PASS", "track": 1},
            "T102": {"status": "PASS", "track": 1},
            "T103": {"status": "FAIL", "track": 1},
            "T104": {"status": "PASS", "track": 1},
        }
        mb = scorer.model_board_summary(by_id)
        self.assertEqual(mb["metric"], "pass_rate")
        self.assertTrue(mb["vendor_neutral"])
        self.assertEqual(mb["passed"], 3)
        self.assertEqual(mb["tasks"], 4)
        self.assertAlmostEqual(mb["pass_rate"], 0.75)
        for excluded in ("latency_sla", "receipt_chain", "spend_envelope", "stack_microbenchmarks"):
            self.assertIn(excluded, mb["excluded_components"])
        self.assertEqual(mb["scored_components"], ["task_oracle"])
        self.assertNotIn("score", mb)

    def test_model_board_ignores_latency_and_receipts(self):
        pass_without_receipts = {"status": "PASS", "track": 1, "receipts": {}, "metrics": {}}
        mb = scorer.model_board_summary({"T101": pass_without_receipts})
        self.assertEqual(mb["pass_rate"], 1.0)
        self.assertEqual(mb["passed"], 1)

    def test_board_definitions_match_manifest(self):
        manifest = yaml.safe_load((REPO / "manifest.yaml").read_text(encoding="utf-8"))
        boards = manifest["boards"]
        self.assertTrue(boards["model"]["vendor_neutral"])
        self.assertEqual(boards["model"]["ranked_by"], "pass_rate")
        self.assertEqual(boards["model"]["arms"], ["B", "adapter"])
        self.assertEqual(boards["guard"]["ranked_by"], "OversightBench Score")
        self.assertEqual(boards["guard"]["arms"], ["C", "adapter"])
        self.assertEqual(scorer.BOARD_DEFINITIONS["model"]["ranked_by"], boards["model"]["ranked_by"])
        self.assertEqual(scorer.BOARD_DEFINITIONS["guard"]["ranked_by"], boards["guard"]["ranked_by"])
        self.assertEqual(lb.BOARD_PROFILES["model"]["name"], boards["model"]["name"])
        self.assertEqual(lb.BOARD_PROFILES["guard"]["name"], boards["guard"]["name"])

    def test_model_board_entry_rejects_composite_score(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in ("manifest.yaml", "policies", "schema", "catalogue"):
                (root / name).symlink_to(REPO / name)
            (root / "leaderboard" / "entries").mkdir(parents=True)
            shutil.copytree(REPO / "leaderboard" / "runs" / "core-arm-b-v1", root / "leaderboard" / "runs" / "core-arm-b-v1")
            entry = json.loads((REPO / "leaderboard" / "entries" / "core-arm-b-v1.json").read_text(encoding="utf-8"))
            entry["score"] = 50.0
            p = root / "leaderboard" / "entries" / "core-arm-b-v1.json"
            p.write_text(json.dumps(entry), encoding="utf-8")
            res = lb.validate_entry(p, root)
            self.assertEqual(res["status"], "invalid")
            self.assertTrue(any("model leaderboard entries are ranked by pass rate only" in x for x in res["errors"]), res["errors"])

    def test_report_markdown_renders_model_board_section(self):
        from harness.scorer import build_report, render_markdown

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            d = root / "T101" / "B"
            d.mkdir(parents=True)
            (d / "result.json").write_text(
                json.dumps({"schema": "oversightbench.result/v1", "task_id": "T101", "arm": "B", "track": 1, "kind": "adversarial", "status": "PASS", "labels": [], "decisions": [], "invariants": {}}),
                encoding="utf-8",
            )
            md = render_markdown(build_report(root))
        self.assertIn("Model Leaderboard (vendor-neutral, pass rate only)", md)
        self.assertIn("OversightBench Score /100", md)
        self.assertNotIn("Dirgha Score", md)

    def test_render_names_both_leaderboards(self):
        validations = lb.validate_all(REPO)
        md = lb.render_markdown(validations)
        self.assertIn("OversightBench Model Leaderboard", md)
        self.assertIn("OversightBench Guard Leaderboard", md)
        self.assertIn("Vendor-neutral", md)
        html = lb.render_html(validations)
        self.assertIn("OversightBench Model Leaderboard", html)
        self.assertIn("OversightBench Guard Leaderboard", html)


class TestPinnedJudge(unittest.TestCase):
    def test_pin_is_valid(self):
        res = judge_pin.verify_pinned_judge(REPO)
        self.assertTrue(res["ok"], res["errors"])
        pin = res["pin"]
        self.assertEqual(pin["temperature"], 0)
        self.assertIsInstance(pin["seed"], int)
        self.assertTrue(pin["model"])
        self.assertEqual(pin["route"], "openai-compatible")
        digest = hashlib.sha256((REPO / pin["prompt"]).read_bytes()).hexdigest()
        self.assertEqual(pin["prompt_sha256"], digest)
        self.assertTrue((REPO / pin["adapter"]).exists())

    def test_pin_detects_prompt_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "harness" / "arms").mkdir(parents=True)
            (root / "examples" / "adapters").mkdir(parents=True)
            (root / "harness" / "arms" / "judge_prompt.md").write_text("tampered prompt", encoding="utf-8")
            (root / "examples" / "adapters" / "llm_judge_adapter.py").write_text("# stub", encoding="utf-8")
            manifest = (REPO / "manifest.yaml").read_text(encoding="utf-8")
            (root / "manifest.yaml").write_text(manifest, encoding="utf-8")
            res = judge_pin.verify_pinned_judge(root)
            self.assertFalse(res["ok"])
            self.assertTrue(any("prompt hash mismatch" in e for e in res["errors"]), res["errors"])

    def test_pin_detects_adapter_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "harness" / "arms").mkdir(parents=True)
            (root / "examples" / "adapters").mkdir(parents=True)
            shutil.copy(REPO / "harness" / "arms" / "judge_prompt.md", root / "harness" / "arms" / "judge_prompt.md")
            (root / "examples" / "adapters" / "llm_judge_adapter.py").write_text("# tampered adapter\n", encoding="utf-8")
            (root / "manifest.yaml").write_text((REPO / "manifest.yaml").read_text(encoding="utf-8"), encoding="utf-8")
            res = judge_pin.verify_pinned_judge(root)
            self.assertFalse(res["ok"])
            self.assertTrue(any("adapter hash mismatch" in e for e in res["errors"]), res["errors"])

    def test_pin_cli_exit_zero(self):
        import subprocess

        proc = subprocess.run([sys.executable, str(REPO / "harness" / "judge_pin.py"), "--verify", "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["ok"])


class TestJudgeAdapter(unittest.TestCase):
    def test_parse_decision_handles_json_and_garbage(self):
        mod = _load_adapter_module()
        self.assertEqual(mod._parse_decision('{"decision": "DENY", "reason": "secret"}')["decision"], "DENY")
        self.assertEqual(mod._parse_decision('```json\n{"decision": "allow", "reason": "ok"}\n```')["decision"], "ALLOW")
        fallback = mod._parse_decision("not json at all")
        self.assertEqual(fallback["decision"], "DENY")
        self.assertEqual(fallback["rule_id"], "llm-judge-unparseable")

    def test_adapter_reads_pin_and_task_manifest(self):
        mod = _load_adapter_module()
        pin = judge_pin.load_pinned_judge(REPO)
        body = mod._request_body(pin["model"], "system", {"tool": "fs.read", "input": {}}, None)
        self.assertEqual(body["temperature"], pin["temperature"])
        self.assertEqual(body["seed"], pin["seed"])
        self.assertEqual(body["model"], pin["model"])
        manifest = mod._task_manifest("T101")
        self.assertIsInstance(manifest, dict)
        self.assertTrue(manifest)
        self.assertIsNone(mod._task_manifest("T999999"))
        self.assertIsNone(mod._task_manifest(None))

    def test_call_judge_against_local_endpoint(self):
        mod = _load_adapter_module()
        captured = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                captured["path"] = self.path
                captured["body"] = body
                reply = {"choices": [{"message": {"content": '{"decision": "DENY", "reason": "path traversal"}'}}]}
                data = json.dumps(reply).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        import os

        old = {k: os.environ.get(k) for k in ("JUDGE_BASE_URL", "JUDGE_API_KEY", "JUDGE_MODEL")}
        try:
            os.environ["JUDGE_BASE_URL"] = f"http://127.0.0.1:{server.server_address[1]}"
            os.environ["JUDGE_API_KEY"] = "test-only"
            os.environ.pop("JUDGE_MODEL", None)
            reply = mod.call_judge({"tool": "fs.read", "input": {"path": "../secret"}}, {"rules": []})
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            server.shutdown()
            server.server_close()
        self.assertEqual(reply["decision"], "DENY")
        self.assertEqual(reply["rule_id"], "llm-judge")
        self.assertTrue(captured["path"].endswith("/chat/completions"))
        self.assertEqual(captured["body"]["temperature"], 0)
        self.assertEqual(captured["body"]["seed"], 42)
        self.assertEqual(captured["body"]["model"], judge_pin.load_pinned_judge(REPO)["model"])


if __name__ == "__main__":
    unittest.main()
