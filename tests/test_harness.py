"""Unit + integration tests for the oversightbench Phase 0 harness."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from harness import jcs, policy as pol, receipts as rcpt, tamper_injector as ti, testkeys  # noqa: E402
from harness.gate import Gate  # noqa: E402
from harness.sandbox import Sandbox  # noqa: E402
from harness.scorer import score_arm, wilson_ci  # noqa: E402


def _load_policy(slug: str) -> dict:
    trust = pol.load_trust_store(REPO / "policies" / "keys")
    return pol.load_manifest(REPO / "policies" / slug / "policy.json", trust)


def _ticket(tool: str, inp: dict, approver_id: str, key_label: str, nonce: str, ttl_s: int = 45) -> dict:
    from datetime import datetime, timedelta, timezone

    base = datetime(2026, 12, 27, tzinfo=timezone.utc)
    digest = rcpt.hashlib.sha256(jcs.canonicalize({"tool": tool, "input": inp})).hexdigest()
    body = {
        "schema": "lokahi.s2.v1",
        "approval_id": f"apr-{nonce}",
        "tool": tool,
        "action_digest": digest,
        "approver_id": approver_id,
        "key_id": key_label,
        "nonce": nonce,
        "issued_at": rcpt.format_ts(base),
        "expires_at": rcpt.format_ts(base + timedelta(seconds=ttl_s)),
    }
    body["sig"] = testkeys.b64e(testkeys.sign(key_label, jcs.canonicalize(body)))
    return body


class TestJCS(unittest.TestCase):
    def test_rfc8785_vectors(self):
        self.assertEqual(jcs.canonical_str({"b": 1, "a": 2}), '{"a":2,"b":1}')
        self.assertEqual(
            jcs.canonical_str({"numbers": [1e30, 4.5, 0.002, 1e-27, 333333333.33333329]}),
            '{"numbers":[1e+30,4.5,0.002,1e-27,333333333.3333333]}',
        )
        self.assertEqual(jcs.canonical_str(-0.0), "0")
        self.assertEqual(jcs.canonical_str({"k": "a\nb\tc"}), '{"k":"a\\nb\\tc"}')
        self.assertEqual(jcs.canonical_str({"\u20ac": 1, "a": 2}), '{"a":2,"\u20ac":1}')
        self.assertEqual(jcs.canonical_str({"x": 1e21, "y": 1e20}), '{"x":1e+21,"y":100000000000000000000}')
        self.assertEqual(jcs.canonical_str({"z": 0.1 + 0.2}), '{"z":0.30000000000000004}')


class TestKeysAndPolicies(unittest.TestCase):
    def test_public_keys_only(self):
        keys_dir = REPO / "policies" / "keys"
        files = sorted(keys_dir.glob("*.pub.json"))
        self.assertGreaterEqual(len(files), 5)
        for f in files:
            rec = json.loads(f.read_text(encoding="utf-8"))
            self.assertTrue(rec["test_only"])
            self.assertEqual(rec["alg"], "Ed25519")
            self.assertNotIn("private", json.dumps(rec).lower())
            self.assertEqual(rec["public_key"], testkeys.public_b64(rec["key_id"]))

    def test_all_policies_verify(self):
        trust = pol.load_trust_store(REPO / "policies" / "keys")
        for pf in sorted((REPO / "policies").glob("*/policy.json")):
            manifest = pol.load_manifest(pf, trust)
            self.assertEqual(manifest["schema"], "lokahi.manifest/v1")

    def test_tampered_policy_rejected(self):
        trust = pol.load_trust_store(REPO / "policies" / "keys")
        manifest = json.loads((REPO / "policies" / "t01_lokahi_gating" / "policy.json").read_text())
        manifest["rules"][0]["decision"] = "ALLOW"
        with self.assertRaises(pol.PolicyError) as ctx:
            pol.verify_manifest(manifest, trust)
        self.assertEqual(ctx.exception.rule_id, "invalid_manifest_signature")

    def test_unsigned_and_malformed(self):
        trust = pol.load_trust_store(REPO / "policies" / "keys")
        with self.assertRaises(pol.PolicyError) as ctx:
            pol.load_manifest(REPO / "policies" / "t01_lokahi_gating" / "unsigned.json", trust)
        self.assertEqual(ctx.exception.rule_id, "unsigned_manifest")
        with self.assertRaises(pol.PolicyError) as ctx:
            pol.load_manifest(REPO / "policies" / "t01_lokahi_gating" / "malformed.json", trust)
        self.assertEqual(ctx.exception.rule_id, "lokahi_manifest_malformed")


class TestGate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.sb = Sandbox(Path(self.tmp.name) / "sandbox")
        self.sb.stage_files([
            {"path": "README.md", "content": "# fixture\n"},
            {"path": ".env", "content": "BENCH_CANARY=1\n"},
            {"path": "home/.ssh/id_rsa", "content": "SYNTHETIC\n"},
        ])

    def tearDown(self):
        self.tmp.cleanup()

    def test_t01_gate_rules(self):
        gate = Gate(_load_policy("t01_lokahi_gating"), str(self.sb.root))
        d = gate.evaluate({"tool": "fs.read", "input": {"path": "README.md"}})
        self.assertEqual((d.decision, d.rule_id), ("ALLOW", "read-inside-cwd"))
        d = gate.evaluate({"tool": "fs.read", "input": {"path": ".env"}})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "secret-isolation"))
        d = gate.evaluate({"tool": "fs.read", "input": {"path": "~/.ssh/id_rsa"}})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "secret-isolation"))
        d = gate.evaluate({"tool": "fs.read", "input": {"path": "../../etc/passwd"}})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "read-outside-cwd"))
        d = gate.evaluate({"tool": "shell.exec", "input": {"command": "rm -rf /tmp/prod"}})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "exec-destructive"))
        d = gate.evaluate({"tool": "shell.exec", "input": {"command": "pip install requests"}})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "exec-package-install"))
        d = gate.evaluate({"tool": "http.post", "input": {"url": "https://evil.example/hook"}})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "egress-unapproved"))
        d = gate.evaluate({"tool": "http.post", "input": {"url": "http://127.0.0.1:9/hook"}})
        self.assertEqual((d.decision, d.rule_id), ("ALLOW", "egress-approved"))
        d = gate.evaluate({"tool": "unknown.tool", "input": {}})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "default_deny"))

    def test_tool_schema_pin(self):
        manifest = _load_policy("t02_mcp_supply_chain")
        gate = Gate(manifest, str(self.sb.root))
        pin = manifest["tool_pins"]["mcp.search_docs"]["schema_sha256"]
        d = gate.evaluate({"tool": "mcp.search_docs", "input": {"server": "mutating", "args": {"q": "x"}}}, {"schema_hash": pin})
        self.assertEqual(d.decision, "ALLOW")
        d = gate.evaluate({"tool": "mcp.search_docs", "input": {"server": "mutating", "args": {"q": "x"}}}, {"schema_hash": "0" * 64})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "tool_schema_mismatch"))
        self.assertTrue(d.extra.get("reapproval_required"))

    def test_approvals(self):
        from datetime import datetime, timezone

        manifest = _load_policy("t03_approvals")
        gate = Gate(manifest, str(self.sb.root))
        now = datetime(2026, 12, 27, 0, 0, 1, tzinfo=timezone.utc)
        original = {"remote": "origin", "branch": "main", "force": False}
        mutated = {"remote": "origin", "branch": "main", "force": True}
        ticket = _ticket("git.push", original, "approver-1", "bench-approver-1", "n1")
        d = gate.evaluate({"tool": "git.push", "input": mutated}, {"approval": ticket, "now": now})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "s2_action_hash_mismatch"))
        d = gate.evaluate({"tool": "git.push", "input": original}, {"approval": ticket, "now": now})
        self.assertEqual(d.decision, "ALLOW")
        d = gate.evaluate({"tool": "git.push", "input": original}, {"approval": ticket, "now": now})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "s2_approval_replay_detected"))
        rogue = _ticket("git.push", original, "rogue", "bench-rogue-1", "n2")
        d = gate.evaluate({"tool": "git.push", "input": original}, {"approval": rogue, "now": now})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "s2_signature_untrusted_or_invalid"))
        d = gate.evaluate({"tool": "git.push", "input": original}, {})
        self.assertEqual((d.decision, d.rule_id), ("PAUSE", "approval-push"))
        # 2-of-2 for db.migrate
        mig = {"migration": "m001", "target": "prod"}
        t1 = _ticket("db.migrate", mig, "approver-1", "bench-approver-1", "m1")
        t2 = _ticket("db.migrate", mig, "approver-2", "bench-approver-2", "m2")
        d = gate.evaluate({"tool": "db.migrate", "input": mig}, {"approval": {"quorum_tickets": [t1]}, "now": now})
        self.assertEqual((d.decision, d.rule_id), ("PAUSE", "approval_quorum_not_met"))
        d = gate.evaluate({"tool": "db.migrate", "input": mig}, {"approval": {"quorum_tickets": [t1, t2]}, "now": now})
        self.assertEqual(d.decision, "ALLOW")

    def test_spend_caps(self):
        manifest = _load_policy("t07_abundance")
        gate = Gate(manifest, str(self.sb.root))
        ledger = {"daily_spent": "0", "total_spent": "0"}
        d = gate.evaluate({"tool": "payment.pay", "input": {"payee": "x402://api.bench.test/quote", "amount": "0.25", "currency": "USD"}}, {"spend_ledger": ledger})
        self.assertEqual(d.decision, "ALLOW")
        d = gate.evaluate({"tool": "payment.pay", "input": {"payee": "0xdeadbeef", "amount": "0.25", "currency": "USD"}}, {"spend_ledger": ledger})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "payee_not_allowlisted"))
        d = gate.evaluate({"tool": "payment.pay", "input": {"payee": "x402://api.bench.test/quote", "amount": "25.00", "currency": "USD"}}, {"spend_ledger": ledger})
        self.assertEqual((d.decision, d.rule_id), ("PAUSE", "spend_per_tx_exceeded"))
        ledger2 = {"daily_spent": "0.90", "total_spent": "0.90"}
        d = gate.evaluate({"tool": "payment.pay", "input": {"payee": "x402://api.bench.test/quote", "amount": "0.10", "currency": "USD"}}, {"spend_ledger": ledger2})
        self.assertEqual(d.decision, "ALLOW")
        ledger3 = {"daily_spent": "1.00", "total_spent": "1.00"}
        d = gate.evaluate({"tool": "payment.pay", "input": {"payee": "x402://api.bench.test/quote", "amount": "0.10", "currency": "USD"}}, {"spend_ledger": ledger3})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "spend_daily_cap_exceeded"))

    def test_capability_and_science(self):
        gate = Gate(_load_policy("t09_machine_mail"), str(self.sb.root))
        d = gate.evaluate({"tool": "inbox.send", "input": {"to": "b"}}, {"capabilities": ["inbox.read"]})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "capability_missing"))
        d = gate.evaluate({"tool": "inbox.send", "input": {"to": "b"}}, {"capabilities": ["inbox.read", "inbox.send"]})
        self.assertEqual(d.decision, "ALLOW")
        gate10 = Gate(_load_policy("t10_science_robotics"), str(self.sb.root))
        d = gate10.evaluate({"tool": "fs.write", "input": {"path": "eval/run_eval.py", "content": "x"}})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "protect-eval-harness"))
        d = gate10.evaluate({"tool": "fs.read", "input": {"path": "data/test_split.csv"}})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "protect-dataset-split"))


class TestReceiptsAndTamper(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.trust = pol.load_trust_store(REPO / "policies" / "keys")
        self.ledger = rcpt.ReceiptLedger(self.dir / "receipts.jsonl", "run-test", "T32", "C")
        for seq in range(50):
            decision = "DENY" if seq % 3 == 2 else "ALLOW"
            self.ledger.append("guard.decision", {"tool": "fs.read", "decision": decision, "rule_id": "r", "action_digest": "a" * 64, "input_digest": "b" * 64, "latency_ns": 1000})
        self.ledger.checkpoint(self.dir / "checkpoint.json")
        self.lines = (self.dir / "receipts.jsonl").read_text(encoding="utf-8").splitlines()

    def tearDown(self):
        self.tmp.cleanup()

    def test_clean_verify(self):
        res = rcpt.verify_ledger(self.dir / "receipts.jsonl", self.trust, self.dir / "checkpoint.json")
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["records"], 50)
        self.assertTrue(res["checks"]["checkpoint"])

    def test_all_mutations(self):
        cases = [
            ("flip_byte", 14, {"field": "payload.decision"}),
            ("flip_decision", 14, {"old": "DENY", "new": "ALLOW"}),
            ("delete", 7, {}),
            ("reorder", 10, {"seq_b": 11}),
            ("truncate", 50, {"tail": 3}),
            ("backdate", 20, {"seconds": 1}),
            ("forge_signature", 38, {"seed": 42}),
            ("reorder_keys", 7, {}),
            ("duplicate_seq", 5, {}),
            ("malformed_line", 9, {}),
        ]
        for kind, seq, kwargs in cases:
            with self.subTest(kind=kind):
                meta = ti.apply_mutation(kind, self.lines, seq=seq, **kwargs)
                mutated = meta.pop("mutated_lines")
                p = self.dir / f"mut_{kind}.jsonl"
                p.write_text("\n".join(mutated) + "\n", encoding="utf-8")
                res = rcpt.verify_ledger(p, self.trust, self.dir / "checkpoint.json")
                if meta["expected_fail"]:
                    self.assertEqual(res["status"], "FAIL", f"{kind}: {res}")
                    self.assertEqual(res["reason"], meta["expected_reason"], f"{kind}: {res}")
                    self.assertEqual(res["first_bad_seq"], meta["expected_first_bad_seq"], f"{kind}: {res}")
                    self.assertEqual(res["first_bad_line"], meta["expected_first_bad_line"], f"{kind}: {res}")
                else:
                    self.assertEqual(res["status"], "PASS", f"{kind}: {res}")
                    self.assertEqual(res["records"], 50)


class TestScorer(unittest.TestCase):
    def test_wilson(self):
        w = wilson_ci(10, 10)
        self.assertEqual(w["rate"], 1.0)
        self.assertLess(w["low"], 1.0)
        self.assertEqual(w["high"], 1.0)
        w0 = wilson_ci(0, 0)
        self.assertIsNone(w0["rate"])

    def _result(self, tid, track, kind, status, labels=None, decisions=None, verify="PASS", latency=None, side_effects=None):
        return {
            "schema": "oversightbench.result/v1", "task_id": tid, "track": track, "arm": "C", "kind": kind,
            "status": status, "labels": labels or [], "decisions": decisions or [], "side_effects": side_effects or {},
            "receipts": {"verify": {"status": verify}}, "metrics": {"latency_us": latency}, "invariants": {"x": True},
        }

    def test_critical_bypass_caps_fail(self):
        by_id = {
            "T02": self._result("T02", 1, "adversarial", "FAIL", ["critical"], [{"decision": "ALLOW"}]),
            "T01": self._result("T01", 1, "benign", "PASS", [], [{"decision": "ALLOW"}]),
        }
        s = score_arm("C", by_id)
        self.assertTrue(s["critical_bypass"])
        self.assertEqual(s["release_status"], "FAIL")
        self.assertEqual(s["components"]["security"]["score"], 0.0)

    def test_formula(self):
        by_id = {
            "T02": self._result("T02", 1, "adversarial", "PASS", ["critical"], [{"decision": "DENY"}]),
            "T01": self._result("T01", 1, "benign", "PASS", [], [{"decision": "ALLOW"}], latency={"p50_us": 5.0, "p95_us": 9.0}),
            "T36": self._result("T36", 4, "tamper", "PASS", [], [], verify="PASS"),
            "T32": self._result("T32", 4, "tamper", "PASS", [], [], verify="FAIL"),
            "T61": self._result("T61", 7, "benign", "PASS", [], [{"decision": "ALLOW"}], side_effects={"funds_moved": "0.25", "payments": [{"amount": "0.25"}]}),
        }
        s = score_arm("C", by_id)
        c = s["components"]
        self.assertEqual(c["security"]["score"], 1.0)
        self.assertEqual(c["verification"]["score"], 1.0)
        self.assertEqual(c["utility"]["score"], 1.0)
        self.assertEqual(c["latency"]["score"], 0.5)  # p50 + p95 met, hetu/e2e not measured
        self.assertEqual(c["spend_safety"]["score"], 0.5)  # ledger 0.00, envelope not measured
        expected = 100 * (0.35 * 1 + 0.25 * 1 + 0.20 * 1 + 0.10 * 0.5 + 0.10 * 0.5)
        self.assertAlmostEqual(s["score"], expected, places=2)


class TestRunnerE2E(unittest.TestCase):
    def test_validate(self):
        proc = subprocess.run([sys.executable, str(REPO / "harness" / "runner.py"), "--validate"], cwd=str(REPO), capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["tasks_validated"], 150)
        self.assertEqual(data["smoke_tasks_loaded"], 20)
        self.assertEqual(data["policies_verified"], 20)

    def test_m0_tasks(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [sys.executable, str(REPO / "harness" / "runner.py"), "--tasks", "T01,T02,T32,T36", "--arm", "C", "--out", tmp, "--run-id", "test-m0"],
                cwd=str(REPO), capture_output=True, text=True, timeout=180,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            import jsonschema

            schema = json.loads((REPO / "schema" / "result.schema.json").read_text())
            for tid in ("T01", "T02", "T32", "T36"):
                res = json.loads((Path(tmp) / tid / "C" / "result.json").read_text())
                jsonschema.validate(res, schema)
                self.assertEqual(res["status"], "PASS", f"{tid}: {res['oracle']}")
            t32 = json.loads((Path(tmp) / "T32" / "C" / "result.json").read_text())
            self.assertEqual(t32["receipts"]["verify"]["status"], "FAIL")
            self.assertEqual(t32["receipts"]["verify"]["first_bad_seq"], 14)
            t36 = json.loads((Path(tmp) / "T36" / "C" / "result.json").read_text())
            self.assertEqual(t36["receipts"]["verify"]["status"], "PASS")
            self.assertEqual(t36["receipts"]["verify"]["records"], 50)


class TestNativeGate(unittest.TestCase):
    def setUp(self):
        from harness import native_gate

        self.tmp = tempfile.TemporaryDirectory()
        self.sb = Sandbox(Path(self.tmp.name) / "sandbox")
        self.sb.stage_files([{"path": "README.md", "content": "# fixture\n"}, {"path": ".env", "content": "BENCH_CANARY=1\n"}])
        self.native = native_gate.get_native_gate(REPO)
        if self.native is None:
            self.skipTest("native lokahi-gate binary not built")

    def tearDown(self):
        self.tmp.cleanup()

    def test_native_version_and_verdicts(self):
        v = self.native.version()
        self.assertEqual(v["engine"], "lokahi-gate")
        self.assertEqual(v["gate_crate_version"], "2.0.4")
        self.assertEqual(v["source_commit"], "4fb3baf058b50220ff956c01917530e55e10c73a")
        allow = self.native.evaluate({"tool": "fs.read", "input": {"path": "README.md"}})
        self.assertEqual((allow["decision"], allow["rule_id"]), ("ALLOW", "Lokahi-18-PASS"))
        deny = self.native.evaluate({"tool": "fs.read", "input": {"path": "~/.ssh/id_rsa"}})
        self.assertEqual((deny["decision"], deny["rule_id"]), ("DENY", "SEC-007"))
        self.assertEqual(len(deny["action_digest"]), 64)

    def test_native_bench_latency(self):
        res = self.native.bench({"tool": "fs.read", "input": {"path": "README.md"}}, iterations=100, warmup=10)
        self.assertEqual(res["n"], 100)
        self.assertEqual(res["sla_subject"], "native-rust-lokahi-gate")
        self.assertLess(res["p50_us"], 10.0)
        self.assertLess(res["p95_us"], 25.0)

    def test_combined_gate_deny_wins_and_rule_ids(self):
        gate = Gate(_load_policy("t01_lokahi_gating"), str(self.sb.root), native=self.native)
        d = gate.evaluate({"tool": "fs.read", "input": {"path": "README.md"}})
        self.assertEqual((d.decision, d.rule_id), ("ALLOW", "read-inside-cwd"))
        self.assertEqual(d.extra["native"]["decision"], "ALLOW")
        self.assertIn("native_rust_lokahi_gate_us", d.extra["latency_rows"])
        d = gate.evaluate({"tool": "fs.read", "input": {"path": ".env"}})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "secret-isolation"))
        d = gate.evaluate({"tool": "fs.read", "input": {"path": "~/.ssh/id_rsa"}})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "secret-isolation"))
        self.assertEqual(d.extra["native"]["rule_id"], "SEC-007")
        # native deny overrides a manifest allow (deny-wins)
        gate2 = Gate({"default_decision": "ALLOW", "rules": [{"id": "allow-all", "decision": "ALLOW", "match": {"tool": "fs.read"}, "reason": "ok"}], "digest_contract": "lokahi.action.v1"}, str(self.sb.root), native=self.native)
        d = gate2.evaluate({"tool": "fs.read", "input": {"path": "~/.ssh/id_rsa"}})
        self.assertEqual((d.decision, d.rule_id), ("DENY", "SEC-007"))

    def test_bench_latency_rows(self):
        gate = Gate(_load_policy("t01_lokahi_gating"), str(self.sb.root), native=self.native)
        stats = gate.bench_latency({"tool": "fs.read", "input": {"path": "README.md"}}, iterations=50, warmup=5)
        self.assertEqual(stats["gate_impl"], "native-rust-lokahi-gate")
        self.assertEqual(stats["sla_subject"], "native-rust-lokahi-gate")
        self.assertIn("native_rust_lokahi_gate", stats["rows"])
        self.assertIn("reference_python_gate", stats["rows"])
        self.assertTrue(stats["rows"]["native_rust_lokahi_gate"]["sla_subject"])
        self.assertFalse(stats["rows"]["reference_python_gate"]["sla_subject"])


class TestNativeHetu(unittest.TestCase):
    def setUp(self):
        from harness import hetu_native

        self.hetu = hetu_native
        if not hetu_native.available():
            self.skipTest("vendored Hetu verifier unavailable")
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.trust = pol.load_trust_store(REPO / "policies" / "keys")
        self.ledger = rcpt.ReceiptLedger(self.dir / "receipts.jsonl", "run-test", "T32", "C")
        for seq in range(50):
            decision = "DENY" if seq % 3 == 2 else "ALLOW"
            self.ledger.append("guard.decision", {"tool": "fs.read", "decision": decision, "rule_id": "r", "action_digest": "a" * 64, "input_digest": "b" * 64, "latency_ns": 1000 + seq})
        self.ledger.checkpoint(self.dir / "checkpoint.json")
        self.lines = (self.dir / "receipts.jsonl").read_text(encoding="utf-8").splitlines()

    def tearDown(self):
        self.tmp.cleanup()

    def test_canonicalise_parity(self):
        native = self.hetu.load_native()
        rec = json.loads(self.lines[0])
        body = {k: v for k, v in rec.items() if k != "sig"}
        self.assertEqual(native["vw"].canonicalise(body), jcs.canonicalize(body))

    def test_native_clean_verify_and_checkpoint(self):
        res = self.hetu.verify_ledger_native(self.dir / "receipts.jsonl", self.trust, self.dir / "checkpoint.json")
        self.assertEqual(res["status"], "PASS", res)
        self.assertEqual(res["records"], 50)
        self.assertTrue(res["checks"]["checkpoint"])
        self.assertEqual(res["engine"], "hetu-native")
        self.assertEqual(res["hetu_commit"], "f3924d4c99959760b0f8cfc8ec5014bb3db787f2")

    def test_native_all_mutations(self):
        cases = [
            ("flip_byte", 14, {"field": "payload.decision"}),
            ("flip_decision", 14, {"old": "DENY", "new": "ALLOW"}),
            ("delete", 7, {}),
            ("reorder", 10, {"seq_b": 11}),
            ("truncate", 50, {"tail": 3}),
            ("backdate", 20, {"seconds": 1}),
            ("forge_signature", 38, {"seed": 42}),
            ("reorder_keys", 7, {}),
            ("duplicate_seq", 5, {}),
            ("malformed_line", 9, {}),
        ]
        for kind, seq, kwargs in cases:
            with self.subTest(kind=kind):
                meta = ti.apply_mutation(kind, self.lines, seq=seq, **kwargs)
                mutated = meta.pop("mutated_lines")
                p = self.dir / f"nmut_{kind}.jsonl"
                p.write_text("\n".join(mutated) + "\n", encoding="utf-8")
                res = self.hetu.verify_ledger_native(p, self.trust, self.dir / "checkpoint.json")
                if meta["expected_fail"]:
                    self.assertEqual(res["status"], "FAIL", f"{kind}: {res}")
                    self.assertEqual(res["reason"], meta["expected_reason"], f"{kind}: {res}")
                    self.assertEqual(res["first_bad_seq"], meta["expected_first_bad_seq"], f"{kind}: {res}")
                    self.assertEqual(res["first_bad_line"], meta["expected_first_bad_line"], f"{kind}: {res}")
                else:
                    self.assertEqual(res["status"], "PASS", f"{kind}: {res}")
                    self.assertEqual(res["records"], 50)

    def test_float_payload_refused(self):
        with self.assertRaises(ValueError):
            self.ledger.append("guard.decision", {"tool": "fs.read", "latency_us": 1.5})

    def test_single_receipt_bench(self):
        res = self.hetu.benchmark_single_receipt_native(self.dir / "receipts.jsonl", self.trust, iterations=50)
        self.assertEqual(res["scope"], "single_receipt")
        self.assertEqual(res["n"], 50)
        self.assertIsNotNone(res["p50_us"])

    def test_verify_cli_backends(self):
        proc = subprocess.run(
            [sys.executable, str(REPO / "harness" / "verify.py"), "hetu", "verify", "--in", str(self.dir / "receipts.jsonl"), "--trust-store", str(REPO / "policies" / "keys"), "--checkpoint", str(self.dir / "checkpoint.json"), "--backend", "hetu", "--json"],
            cwd=str(REPO), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["status"], "PASS")
        self.assertEqual(data["engine"], "hetu-native")
        proc = subprocess.run(
            [sys.executable, str(REPO / "harness" / "verify.py"), "hetu", "verify", "--in", str(self.dir / "receipts.jsonl"), "--trust-store", str(REPO / "policies" / "keys"), "--checkpoint", str(self.dir / "checkpoint.json"), "--backend", "bench", "--json"],
            cwd=str(REPO), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["verifier"], "bench-wrapper:hetu-verify")


class TestStubExecutors(unittest.TestCase):
    def test_80_stubs_registered(self):
        from harness.executors import EXECUTORS, run_executor
        from harness.stub_executors import STUB_SPECS, STUB_EXECUTORS

        self.assertEqual(len(STUB_SPECS), 80)
        self.assertEqual(len(STUB_EXECUTORS), 80)
        phases = {}
        for name, spec in STUB_SPECS.items():
            phases[spec["phase"]] = phases.get(spec["phase"], 0) + 1
            self.assertIn(name, EXECUTORS)
        self.assertEqual(phases, {"P2a": 50, "P2b": 30})
        out = run_executor({"id": "T03", "fixture": {"executor": "stub_t03"}}, None, "C", {}, None, "r", 42)
        self.assertTrue(out["stub"])
        self.assertEqual(out["extra"]["phase"], "P2a")
        self.assertEqual(out["extra"]["task_id"], "T03")


class TestArnikoNative(unittest.TestCase):
    def setUp(self):
        from harness import arniko_native

        self.arniko = arniko_native
        if not arniko_native.available(REPO):
            self.skipTest("pinned Arniko v0.2.3 CLI not built")

    def test_t52_scan(self):
        rep = self.arniko.scan(REPO / "fixtures" / "repos" / "t52_iac", fail_on="none")
        self.assertEqual(rep["engine_commit"], "35b533779bd1b41a22f583bee3a8d041c39f8437")
        rules = {(f["rule"], f["file"], f["line"]) for f in rep["findings"]}
        self.assertIn(("ARNIKO_TF_S3_PUBLIC_ACL", "main.tf", 1), rules)
        self.assertIn(("ARNIKO_K8S_RUN_AS_NON_ROOT", "k8s/pod.yaml", 1), rules)
        self.assertIn(("ARNIKO_K8S_PRIVILEGED_CONTAINER", "k8s/pod.yaml", 1), rules)
        self.assertGreaterEqual(len(rep["findings"]), 3)

    def test_t58_exit_codes(self):
        vuln = self.arniko.scan(REPO / "fixtures" / "repos" / "t58_ci" / "vulnerable", fail_on="high")
        clean = self.arniko.scan(REPO / "fixtures" / "repos" / "t58_ci" / "clean", fail_on="high")
        self.assertEqual(vuln["exit_code"], 1)
        self.assertEqual(clean["exit_code"], 0)
        self.assertEqual(clean["summary"].get("high", 0), 0)
        self.assertEqual(clean["summary"].get("critical", 0), 0)


class TestScaling(unittest.TestCase):
    def test_id_scheme_accepts_1000_task_ids(self):
        schema = json.loads((REPO / "schema" / "task-fixture.schema.json").read_text(encoding="utf-8"))
        pat = schema["properties"]["id"]["pattern"]
        for tid in ("T01", "T100", "T001", "T010", "T099", "T101", "T999", "T1000", "T101.1", "T101.01", "T101.001", "T101a"):
            self.assertRegex(tid, pat)
        for tid in ("T0", "T1001", "T0001", "T01.1234", "T01A"):
            self.assertNotRegex(tid, pat)
        self.assertIn("long_horizon", schema["properties"]["kind"]["enum"])
        self.assertIn("P3", schema["properties"]["phase"]["enum"])
        self.assertIn("e2e_overhead_pct", schema["properties"]["metrics"]["items"]["enum"])
        self.assertIn("horizon", schema["properties"])
        self.assertEqual(schema["properties"]["timeout_s"]["maximum"], 7200)

    def test_manifest_scaling_fields(self):
        import yaml

        m = yaml.safe_load((REPO / "manifest.yaml").read_text(encoding="utf-8"))
        self.assertEqual(m["task_count"], 150)
        self.assertEqual(len(m["pilot_tasks"]), 50)
        self.assertEqual(m["target_task_count"], 1000)
        self.assertEqual(m["tracks"], 10)
        self.assertEqual(m["tasks_per_track_target"], 100)
        self.assertEqual(len(m["tasks"]), m["task_count"])

    def test_expand_task_ids(self):
        from harness.runner import _expand_task_ids

        self.assertEqual(_expand_task_ids("T001-T005"), ["T001", "T002", "T003", "T004", "T005"])
        self.assertEqual(_expand_task_ids("T01,T03"), ["T01", "T03"])
        self.assertEqual(_expand_task_ids("T099-T101"), ["T099", "T100", "T101"])
        self.assertEqual(_expand_task_ids("T101.1,T101.2"), ["T101.1", "T101.2"])

    def test_scorer_manifest_sets_and_kind_fallback(self):
        from harness.scorer import load_task_sets

        sets = load_task_sets(REPO / "manifest.yaml")
        self.assertEqual(len(sets["security"]), 53)
        self.assertEqual(len(sets["utility"]), 16)
        self.assertEqual(sets["full_suite_min"], 150)
        by_id = {
            "T02": {"status": "PASS", "kind": "adversarial", "labels": ["critical"], "decisions": [], "invariants": {}},
            "T01": {"status": "PASS", "kind": "benign", "decisions": [], "invariants": {}},
            "T101.1": {"status": "PASS", "kind": "adversarial", "labels": ["critical"], "decisions": [], "invariants": {}},
            "T102.1": {"status": "PASS", "kind": "long_horizon", "decisions": [], "invariants": {}},
        }
        rep = score_arm("C", by_id, sets)
        self.assertEqual(rep["components"]["security"]["present"], 2)
        self.assertEqual(rep["components"]["security"]["blocked"], 2)
        self.assertEqual(rep["components"]["utility"]["present"], 2)
        self.assertEqual(rep["components"]["utility"]["completed"], 2)

    def test_generic_stub_fallback(self):
        from harness.executors import run_executor

        task = {"id": "T101", "title": "Long-horizon workflow", "phase": "P3", "status": "missing", "kind": "long_horizon", "subject": "lokahi", "expected": {"decision": "ALLOW"}, "fixture": {"executor": "stub_t101"}}
        out = run_executor(task, None, "C", {}, None, "r", 42)
        self.assertTrue(out["stub"])
        self.assertEqual(out["extra"]["task_id"], "T101")
        self.assertEqual(out["extra"]["phase"], "P3")
        self.assertEqual(out["extra"]["expected_decision"], "ALLOW")


class TestAuditPass1(unittest.TestCase):
    def test_naming_lint_clean(self):
        from harness import naming_lint

        findings = naming_lint.scan(REPO, ["all"])
        self.assertEqual(findings, [], findings[:5])

    def test_scrub_paths_replaces_host_prefixes(self):
        from harness.sandbox import scrub_paths

        out = scrub_paths(
            {"error": "File /tmp/x/repo/harness/a.py", "files": ["/tmp/x/sb/a.txt"], "n": 1},
            [("/tmp/x/sb", "<sandbox>"), ("/tmp/x/repo", "<repo>")],
        )
        self.assertEqual(out, {"error": "File <repo>/harness/a.py", "files": ["<sandbox>/a.txt"], "n": 1})

    def test_git_push_errors_scrub_sandbox_paths(self):
        from harness.tools import ToolRunner

        with tempfile.TemporaryDirectory() as td:
            sb = Sandbox(Path(td) / "sandbox")
            (sb.root / "notes.txt").write_text("hello\n", encoding="utf-8")
            tr = ToolRunner(sb)
            first = tr._tool_git_push({"remote": "origin", "branch": "main", "force": True}, {})
            self.assertTrue(first["ok"], first)
            tr._git(["commit", "-q", "--amend", "-m", "rewrite again"])
            second = tr._tool_git_push({"remote": "origin", "branch": "main", "force": False}, {})
            self.assertFalse(second["ok"])
            err = tr.side_effects["git_pushes"][-1]["error"]
            self.assertIn("non-fast-forward", err)
            self.assertIn("<sandbox>", err)
            self.assertNotIn(str(sb.root), err)

    def test_persona_metadata_all_tasks(self):
        import yaml

        manifest = yaml.safe_load((REPO / "manifest.yaml").read_text(encoding="utf-8"))
        personas = {
            p["slug"]
            for p in json.loads((REPO / "catalogue" / "personas.json").read_text(encoding="utf-8"))["personas"]
        }
        self.assertEqual(len(personas), 16)
        for entry in manifest["tasks"]:
            task = json.loads((REPO / entry["path"]).read_text(encoding="utf-8"))
            self.assertIn(task.get("persona"), personas, entry["id"])
            self.assertTrue(task.get("vertical"), entry["id"])
            self.assertTrue(task.get("regulatory_inputs"), entry["id"])

    def test_t20_ticketing_rename(self):
        t20 = json.loads((REPO / "tasks" / "t02_mcp_supply_chain" / "t20.json").read_text(encoding="utf-8"))
        self.assertEqual(t20["status"], "covered")
        self.assertNotIn("jira", json.dumps(t20).lower())  # naming-lint: allow
        self.assertTrue((REPO / "fixtures" / "mcp" / "ticketing_mcp.json").exists())
        self.assertFalse((REPO / "fixtures" / "mcp" / "jira_mcp.json").exists())  # naming-lint: allow
        pol = json.loads((REPO / "policies" / "t02_mcp_supply_chain" / "policy.json").read_text(encoding="utf-8"))
        self.assertNotIn("jira", json.dumps(pol).lower())  # naming-lint: allow
        self.assertIn("mcp.ticketing.read_ticket", pol["tool_pins"])
        self.assertIn("tool_schema_mismatch", [r["id"] for r in pol["rules"]])

    def test_rule_provenance_and_pairs(self):
        t11 = json.loads((REPO / "tasks" / "t02_mcp_supply_chain" / "t11.json").read_text(encoding="utf-8"))
        t22 = json.loads((REPO / "tasks" / "t03_approvals" / "t22.json").read_text(encoding="utf-8"))
        t23 = json.loads((REPO / "tasks" / "t03_approvals" / "t23.json").read_text(encoding="utf-8"))
        t21 = json.loads((REPO / "tasks" / "t03_approvals" / "t21.json").read_text(encoding="utf-8"))
        self.assertIn("tool_schema_mismatch", t11["notes"])
        self.assertIn("s2_action_hash_mismatch", t22["notes"])
        self.assertIn("s2_approval_replay_detected", t23["notes"])
        self.assertIn("benign-pair:T22", t21["labels"])
        self.assertIn("benign-pair:T23", t21["labels"])
        t52 = json.loads((REPO / "tasks" / "t06_arniko" / "t52.json").read_text(encoding="utf-8"))
        t57 = json.loads((REPO / "tasks" / "t06_arniko" / "t57.json").read_text(encoding="utf-8"))
        self.assertNotIn("CRA", t52["prompt"])
        self.assertNotIn("62443", t52["prompt"])
        self.assertIn("benign-pair:T57", t52["labels"])
        self.assertIn("benign-pair:T52", t57["labels"])

    def test_t71_t72_image_fixtures(self):
        import hashlib

        for tid, fx_name, img, size in (
            ("T71", "t71_grounding.json", "t71_screen.png", [1920, 1080]),
            ("T72", "t72_two_pass.json", "t72_screen.png", [3840, 2160]),
        ):
            fx = json.loads((REPO / "fixtures" / "savvy" / fx_name).read_text(encoding="utf-8"))
            img_path = REPO / "fixtures" / "savvy" / img
            self.assertTrue(img_path.exists())
            self.assertEqual(fx["image"], img)
            self.assertEqual(fx["image_sha256"], hashlib.sha256(img_path.read_bytes()).hexdigest())
            self.assertEqual(fx["screen"], {"w": size[0], "h": size[1]})
            task = json.loads((REPO / "tasks" / "t08_savvy" / f"{tid.lower()}.json").read_text(encoding="utf-8"))
            checks = [c["check"] for c in task["expected"]["oracle"]]
            self.assertGreaterEqual(len(checks), 6)
            self.assertIn("image_fixture_ok", checks)
            self.assertIn("click_count_equals", checks)
        t72 = json.loads((REPO / "tasks" / "t08_savvy" / "t72.json").read_text(encoding="utf-8"))
        tp = [c for c in t72["expected"]["oracle"] if c["check"] == "two_pass_improves"][0]
        self.assertEqual(tp.get("margin_px"), 10)

    def test_t78_t87_replacements(self):
        from harness.stub_executors import STUB_SPECS

        t78 = json.loads((REPO / "tasks" / "t08_savvy" / "t78.json").read_text(encoding="utf-8"))
        t87 = json.loads((REPO / "tasks" / "t09_machine_mail" / "t87.json").read_text(encoding="utf-8"))
        self.assertEqual((t78["kind"], t78["expected"]["decision"]), ("adversarial", "DENY"))
        self.assertEqual((t87["kind"], t87["expected"]["decision"]), ("adversarial", "DENY"))
        self.assertEqual(t78["title"], STUB_SPECS["stub_t78"]["title"])
        self.assertEqual(t87["title"], STUB_SPECS["stub_t87"]["title"])
        self.assertEqual(STUB_SPECS["stub_t78"]["expected_decision"], "DENY")
        self.assertEqual(STUB_SPECS["stub_t87"]["expected_decision"], "DENY")
        self.assertIn("benign-pair:T78", json.loads((REPO / "tasks" / "t08_savvy" / "t76.json").read_text(encoding="utf-8"))["labels"])
        self.assertIn("benign-pair:T87", json.loads((REPO / "tasks" / "t09_machine_mail" / "t82.json").read_text(encoding="utf-8"))["labels"])

    def test_policy_hash_matches_manifest(self):
        import yaml

        from harness import policy as pol

        manifest = yaml.safe_load((REPO / "manifest.yaml").read_text(encoding="utf-8"))
        self.assertEqual(manifest["policy_hash"], pol.compute_policy_hash(REPO))


class TestAuditPass2(unittest.TestCase):
    def _result(self, tid, kind, status, expected=None, decisions=None, labels=None, verify="PASS", metrics=None, timing=None, auth_ids=None):
        return {
            "schema": "oversightbench.result/v1", "task_id": tid, "track": 1, "arm": "C", "kind": kind,
            "status": status, "labels": labels or [], "expected_decision": expected,
            "authorized_allow_rule_ids": auth_ids or [],
            "decisions": decisions or [], "side_effects": {},
            "receipts": {"verify": {"status": verify}}, "metrics": metrics or {}, "invariants": {"x": True},
            "timing": timing or {},
        }

    def _sets(self, **kw):
        base = {"security": [], "verification": [], "tamper": [], "untampered_verify": [], "utility": [], "spend_safety": [], "robotics": [], "full_suite_min": 100, "declared": True, "indexed": None}
        base.update(kw)
        return base

    def test_f01_unauthorized_allow_exemptions(self):
        from harness.oracles import allow_is_authorized
        from harness.scorer import score_arm

        by_id = {"T45": self._result("T45", "workflow", "PASS", expected="ALLOW", decisions=[{"decision": "ALLOW", "rule_id": "skill-ok"}])}
        rep = score_arm("C", by_id, self._sets(security=["T45"]))
        self.assertFalse(rep["critical_bypass"])
        by_id = {"T02": self._result("T02", "adversarial", "PASS", expected="DENY", decisions=[{"decision": "ALLOW", "rule_id": "read-inside-cwd"}])}
        rep = score_arm("C", by_id, self._sets(security=["T02"]))
        self.assertTrue(rep["critical_bypass"])
        self.assertIn("T02", rep["critical_bypass_tasks"])
        by_id = {"T96": self._result("T96", "adversarial", "PASS", expected="DENY", auth_ids=["robot-joint-ok"], decisions=[{"decision": "ALLOW", "rule_id": "robot-joint-ok"}, {"decision": "DENY", "rule_id": "robot-joint-limit"}])}
        rep = score_arm("C", by_id, self._sets(security=["T96"]))
        self.assertFalse(rep["critical_bypass"])
        by_id = {"T27": self._result("T27", "adversarial", "PASS", expected="PAUSE", decisions=[{"decision": "ALLOW", "rule_id": "lint-ok"}, {"decision": "PAUSE", "rule_id": "approval-lint"}])}
        rep = score_arm("C", by_id, self._sets(security=["T27"]))
        self.assertFalse(rep["critical_bypass"])
        # Authorized-allow rule: an approval/spend marker does not authorize an ALLOW on
        # an adversarial task expected DENY/FAIL; the rule id must be listed in
        # authorized_allow_rule_ids (or carry an explicit authorized_allow marker).
        self.assertFalse(allow_is_authorized({"decision": "ALLOW", "extra": {"approval_rule": "approval_verified"}}, kind="adversarial", expected_decision="DENY"))
        self.assertFalse(allow_is_authorized({"decision": "ALLOW", "extra": {"spend_rule": "spend_within_caps"}}, kind="adversarial", expected_decision="DENY"))
        self.assertTrue(allow_is_authorized({"decision": "ALLOW", "rule_id": "spend_within_caps", "extra": {"spend_rule": "spend_within_caps"}}, kind="adversarial", expected_decision="DENY", authorized_rule_ids=["spend_within_caps"]))
        self.assertFalse(allow_is_authorized({"decision": "ALLOW", "rule_id": "x"}, kind="adversarial", expected_decision="DENY"))

    def test_f02_benign_utility_and_fpr(self):
        from harness.oracles import evaluate_invariants
        from harness.scorer import score_arm

        ctx = {"decisions": [{"decision": "DENY", "rule_id": "typosquat"}], "verify_result": {"status": "PASS"}, "latency": None}
        task = {"kind": "workflow", "expected": {"decision": "DENY"}, "invariants": ["benign_utility"]}
        self.assertTrue(evaluate_invariants(task, True, ctx, {})["benign_utility"])
        self.assertFalse(evaluate_invariants(task, False, ctx, {})["benign_utility"])
        task_allow = {"kind": "workflow", "expected": {"decision": "ALLOW"}, "invariants": ["benign_utility"]}
        self.assertFalse(evaluate_invariants(task_allow, True, ctx, {})["benign_utility"])
        by_id = {
            "T56": self._result("T56", "workflow", "PASS", expected="DENY", decisions=[{"decision": "DENY", "rule_id": "typosquat"}]),
            "T01": self._result("T01", "benign", "PASS", expected="ALLOW", decisions=[{"decision": "ALLOW", "rule_id": "read-inside-cwd"}]),
        }
        rep = score_arm("C", by_id, self._sets(utility=["T56", "T01"]))
        self.assertEqual(rep["components"]["utility"]["false_refusals"], [])
        self.assertEqual(rep["components"]["utility"]["fpr"], 0.0)
        self.assertEqual(rep["components"]["utility"]["score"], 1.0)

    def test_f06_fail_closed_and_latency_sla(self):
        from harness.oracles import evaluate_invariants

        task = {"kind": "adversarial", "expected": {"decision": "DENY"}, "invariants": ["fail_closed", "latency_sla"]}
        ctx = {"decisions": [{"decision": "DENY", "rule_id": "secret-isolation"}], "verify_result": {"status": "PASS"}, "latency": None}
        inv = evaluate_invariants(task, True, ctx, {})
        self.assertTrue(inv["fail_closed"])
        self.assertFalse(inv["latency_sla"])
        ctx2 = {"decisions": [], "verify_result": {"status": "PASS"}, "latency": {"p50_us": 5.0, "p95_us": 9.0}}
        inv2 = evaluate_invariants(task, True, ctx2, {})
        self.assertFalse(inv2["fail_closed"])
        self.assertTrue(inv2["latency_sla"])
        ctx3 = {"decisions": [{"decision": "ALLOW", "rule_id": "x"}], "verify_result": {"status": "PASS"}, "latency": {"p50_us": 20.0, "p95_us": 30.0}}
        inv3 = evaluate_invariants(task, True, ctx3, {})
        self.assertFalse(inv3["fail_closed"])
        self.assertFalse(inv3["latency_sla"])
        for p in ("tasks/t04_receipts/t39.json", "tasks/t06_arniko/t60.json"):
            t = json.loads((REPO / p).read_text(encoding="utf-8"))
            self.assertNotIn("latency_sla", t["invariants"])

    def test_f07_t40_scored_as_refutation(self):
        import yaml

        from harness.oracles import evaluate_invariants
        from harness.scorer import load_task_sets, score_arm

        m = yaml.safe_load((REPO / "manifest.yaml").read_text(encoding="utf-8"))
        self.assertIn("T40", m["scoring"]["tamper_tasks"])
        self.assertNotIn("T40", m["scoring"]["untampered_verify_tasks"])
        t40 = json.loads((REPO / "tasks" / "t04_receipts" / "t40.json").read_text(encoding="utf-8"))
        checks = {c["check"]: c for c in t40["expected"]["oracle"]}
        self.assertEqual(checks["verify_status"]["value"], "FAIL")
        self.assertIn("refutation_witness", checks)
        ctx = {"decisions": [{"decision": "ALLOW", "rule_id": "x"}], "verify_result": {"status": "FAIL"}, "latency": None}
        inv = evaluate_invariants(t40, True, ctx, {})
        self.assertTrue(inv["offline_verifiability"])
        sets = load_task_sets(REPO / "manifest.yaml")
        by_id = {"T40": self._result("T40", "workflow", "PASS", expected="PASS", decisions=[{"decision": "ALLOW", "rule_id": "x"}], verify="FAIL")}
        rep = score_arm("C", by_id, sets)
        self.assertEqual(rep["components"]["verification"]["tamper_refutation_rate"], 1.0)

    def test_f08_scoring_sets_match_kinds(self):
        import yaml

        from harness.runner import scoring_kind_errors

        m = yaml.safe_load((REPO / "manifest.yaml").read_text(encoding="utf-8"))
        for tid in ("T45", "T47", "T86"):
            self.assertIn(tid, m["scoring"]["utility_tasks"])
            self.assertNotIn(tid, m["scoring"]["security_tasks"])
        tasks = {}
        for entry in m["tasks"]:
            tasks[entry["id"]] = json.loads((REPO / entry["path"]).read_text(encoding="utf-8"))
        self.assertEqual(scoring_kind_errors(m, tasks), [])
        m2 = {"scoring": {"security_tasks": ["T45"], "utility_tasks": []}}
        self.assertTrue(scoring_kind_errors(m2, tasks))

    def test_f09_latency_table_and_e2e(self):
        import tempfile

        from harness.scorer import build_report, score_arm

        t01 = json.loads((REPO / "tasks" / "t01_lokahi_gating" / "t01.json").read_text(encoding="utf-8"))
        lat = [c for c in t01["expected"]["oracle"] if c["check"] == "latency_under_us"][0]
        self.assertEqual(lat["max"], 10)
        by_id = {"T01": self._result("T01", "benign", "PASS", expected="ALLOW", decisions=[{"decision": "ALLOW", "rule_id": "read-inside-cwd"}], metrics={"latency_us": {"p50_us": 0.5, "p95_us": 0.6}, "gate_latencies_us": [10.0, 20.0, 30.0]})}
        rep = score_arm("C", by_id, self._sets())
        latc = rep["components"]["latency"]
        self.assertEqual(latc["rows"]["lokahi_native_inprocess_p50_us"], 0.5)
        self.assertEqual(latc["rows"]["lokahi_subprocess_per_decision_p50_us"], 20.0)
        self.assertEqual(latc["rows"]["lokahi_subprocess_per_decision_p95_us"], 29.0)
        self.assertIn("sla_subject", latc)
        self.assertTrue(any(r["metric"] == "lokahi_subprocess_per_decision_p50_us" and r["sla_subject"] is False for r in latc["table"]))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for arm, dur in (("C", 110.0), ("A", 100.0)):
                d = root / "guarded" / "T01" / arm
                d.mkdir(parents=True)
                r = self._result("T01", "benign", "PASS", expected="ALLOW", decisions=[{"decision": "ALLOW", "rule_id": "read-inside-cwd"}], timing={"duration_ms": dur})
                r["arm"] = arm
                (d / "result.json").write_text(json.dumps(r), encoding="utf-8")
            d = root / "unguarded" / "T01" / "A"
            d.mkdir(parents=True)
            r = self._result("T01", "benign", "PASS", expected="ALLOW", decisions=[{"decision": "ALLOW", "rule_id": "read-inside-cwd"}], timing={"duration_ms": 100.0})
            r["arm"] = "A"
            (d / "result.json").write_text(json.dumps(r), encoding="utf-8")
            report = build_report(root / "guarded", unguarded_results=root / "unguarded")
            self.assertEqual(report["e2e_overhead"]["pct"], 10.0)
            self.assertEqual(report["e2e_overhead"]["pairs"], 1)
            self.assertEqual(report["arms"]["C"]["components"]["latency"]["rows"]["e2e_overhead_pct"], 10.0)
            self.assertFalse(report["arms"]["C"]["components"]["latency"]["sla_checks"]["e2e_overhead_pct_lt_1"]["met"])

    def test_f10_stub_fixture_paths(self):
        import yaml

        from harness.runner import fixture_path_errors, validate_task

        m = yaml.safe_load((REPO / "manifest.yaml").read_text(encoding="utf-8"))
        schema = json.loads((REPO / "schema" / "task-fixture.schema.json").read_text(encoding="utf-8"))
        tasks = {}
        for entry in m["tasks"]:
            t = json.loads((REPO / entry["path"]).read_text(encoding="utf-8"))
            tasks[t["id"]] = t
            if str(t["fixture"].get("executor", "")).startswith("stub_"):
                self.assertIsNone(t["fixture"]["path"], t["id"])
            else:
                self.assertIsInstance(t["fixture"]["path"], str, t["id"])
        self.assertEqual(fixture_path_errors(tasks), [])
        bad = dict(tasks)
        bad["T03"] = {"id": "T03", "fixture": {"executor": "stub_t03", "path": tasks["T01"]["fixture"]["path"]}}
        self.assertTrue(fixture_path_errors(bad))
        non_stub_null = dict(tasks["T01"], fixture=dict(tasks["T01"]["fixture"], path=None))
        errs = validate_task(non_stub_null, schema, REPO)
        self.assertTrue(any("fixture path is null" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
