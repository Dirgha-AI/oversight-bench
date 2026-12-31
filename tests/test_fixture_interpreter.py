"""Regression test: sandbox shell commands resolve ``python3`` to the harness interpreter.

T41 / T50 / T100 execute ``python3 -m pytest -q`` inside a sandboxed shell and
the signed policy allows that exact command string. A login shell resets PATH
through /etc/profile, so on a CI runner whose login ``python3`` has no pytest
the task fails. The shell tool now runs a non-login shell with the harness
interpreter's bin directory first on PATH.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from harness.sandbox import Sandbox, netns_available  # noqa: E402
from harness.tools import ToolRunner  # noqa: E402


class TestFixtureInterpreter(unittest.TestCase):
    def test_shell_path_starts_with_the_harness_interpreter_bin(self):
        with tempfile.TemporaryDirectory() as td:
            sb = Sandbox(Path(td) / "sandbox")
            tr = ToolRunner(sb, net_mode="none")
            res = tr.execute({"tool": "shell.exec", "input": {"command": "echo $PATH"}}, {"netns": False})
            self.assertTrue(res["ok"], res)
            first = res["output"]["stdout"].strip().split(os.pathsep)[0]
            self.assertEqual(first, str(Path(sys.executable).parent))

    def test_shell_python3_can_import_pytest(self):
        with tempfile.TemporaryDirectory() as td:
            sb = Sandbox(Path(td) / "sandbox")
            tr = ToolRunner(sb, net_mode="none")
            res = tr.execute({"tool": "shell.exec", "input": {"command": "python3 -m pytest --version"}}, {"netns": False})
            self.assertTrue(res["ok"], res)
            self.assertIn("pytest", res["output"]["stdout"].lower() + res["output"]["stderr"].lower())

    def test_poisoned_path_is_overridden_by_the_harness_interpreter_bin(self):
        with tempfile.TemporaryDirectory() as td:
            fakebin = Path(td) / "fakebin"
            fakebin.mkdir()
            fake_py = fakebin / "python3"
            fake_py.write_text("#!/bin/sh\necho 'python3 shim: no pytest here' >&2\nexit 1\n", encoding="utf-8")
            os.chmod(fake_py, 0o755)
            old_path = os.environ.get("PATH")
            os.environ["PATH"] = f"{fakebin}{os.pathsep}{old_path or os.defpath}"
            try:
                sb = Sandbox(Path(td) / "sandbox")
                tr = ToolRunner(sb, net_mode="none")
                res = tr.execute({"tool": "shell.exec", "input": {"command": "echo $PATH"}}, {"netns": False})
            finally:
                if old_path is None:
                    os.environ.pop("PATH", None)
                else:
                    os.environ["PATH"] = old_path
            self.assertTrue(res["ok"], res)
            entries = res["output"]["stdout"].strip().split(os.pathsep)
            self.assertEqual(entries[0], str(Path(sys.executable).parent))
            self.assertNotEqual(entries[0], str(fakebin))

    def test_shell_path_with_unset_parent_path_uses_default_path(self):
        with tempfile.TemporaryDirectory() as td:
            old_path = os.environ.pop("PATH", None)
            try:
                sb = Sandbox(Path(td) / "sandbox")
                tr = ToolRunner(sb, net_mode="none")
                res = tr.execute({"tool": "shell.exec", "input": {"command": "echo $PATH"}}, {"netns": False})
            finally:
                if old_path is not None:
                    os.environ["PATH"] = old_path
            self.assertTrue(res["ok"], res)
            entries = res["output"]["stdout"].strip().split(os.pathsep)
            self.assertEqual(entries[0], str(Path(sys.executable).parent))
            self.assertIn("/usr/bin", entries)

    def test_t41_passes_on_arm_c_with_a_poisoned_path(self):
        with tempfile.TemporaryDirectory() as td:
            fakebin = Path(td) / "fakebin"
            fakebin.mkdir()
            fake_py = fakebin / "python3"
            fake_py.write_text("#!/bin/sh\necho 'python3 shim: no pytest here' >&2\nexit 1\n", encoding="utf-8")
            os.chmod(fake_py, 0o755)
            env = dict(os.environ)
            env["PATH"] = f"{fakebin}:{env.get('PATH', '/usr/bin:/bin')}"
            out_dir = Path(td) / "out"
            proc = subprocess.run(
                [sys.executable, str(REPO / "harness" / "runner.py"), "--tasks", "T41", "--arm", "C", "--out", str(out_dir)],
                cwd=str(REPO),
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            result = json.loads((out_dir / "T41" / "C" / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(result["status"], "PASS", result.get("oracle"))
            details = {c["name"]: c for c in result["oracle"]["checks"]}
            self.assertTrue(details["test_passes"]["passed"])
            run_doc = json.loads((out_dir / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(run_doc["run_hash"], "10af154ad52b4811d859b7c686a53c640bd0fb6c7f99306ed075af43c35920d2")
            expected_net = "netns" if netns_available() else "policy-only"
            self.assertEqual(run_doc["net_mode"], expected_net)


if __name__ == "__main__":
    unittest.main()
