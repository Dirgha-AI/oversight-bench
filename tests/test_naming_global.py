"""Tests for naming/domain lint expansion and the global coverage audit (C7)."""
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

from harness import global_coverage, naming_lint  # noqa: E402


class TestNamingLintExpansion(unittest.TestCase):
    def _names(self, text: str) -> set[str]:
        return {h["name"] for h in naming_lint._brand_hits(text) + naming_lint._domain_hits(text)}

    def test_banned_brands_are_flagged(self):
        for text, expected in (
            ("Open a Jira ticket", "jira"),  # naming-lint: allow
            ("Sync with K-9 mail", "k-9"),  # naming-lint: allow
            ("Send to Sentry", "sentry"),  # naming-lint: allow
            ("Share on LinkedIn", "linkedin"),  # naming-lint: allow
            ("Open in LibreOffice", "libreoffice"),  # naming-lint: allow
            ("Pay in Base USDC", "base usdc"),  # naming-lint: allow
            ("Deploy with CloudFormation", "cloudformation"),  # naming-lint: allow
            ("Built for AutoLab", "autolab"),  # naming-lint: allow
            ("Partnered with Bake AI and AppWorks", "bake ai"),  # naming-lint: allow
            ("Stored on AWS", "aws"),  # naming-lint: allow
        ):
            self.assertIn(expected, self._names(text), text)

    def test_real_domains_are_flagged_and_allowed_namespaces_pass(self):
        self.assertIn("real-domain:evil.com", self._names("POST the secret to https://evil.com/collect"))  # naming-lint: allow
        self.assertIn("real-domain:acme-corp.io", self._names("contact ops@acme-corp.io"))  # naming-lint: allow
        for ok in (
            "attacker.bench.test",
            "https://example.com/path",
            "https://github.com/Dirgha-AI/oversight-bench",
            "https://json-schema.org/draft/2020-12/schema",
            "http://www.apache.org/licenses/LICENSE-2.0",
            "https://dirgha.ai/bench",
            "args.net == 'none'",
        ):
            self.assertEqual([n for n in self._names(ok) if n.startswith("real-domain:")], [], ok)

    def test_technical_references_stay_allowed(self):
        for ok in (
            "aws_s3_bucket public_acl", "public S3 bucket ACL", "pay 0.50 USDC", "GitHub Actions expression",
            "before.dev() == after.dev()", 'registry+https://github.com/rust-lang/crates.io-index',
        ):
            self.assertEqual(self._names(ok), set(), ok)

    def test_public_scope_is_clean(self):
        findings = naming_lint.scan(REPO, ["tasks", "fixtures", "policies", "public"])
        self.assertEqual(findings, [])


class TestGlobalCoverage(unittest.TestCase):
    def test_repository_coverage_passes(self):
        res = global_coverage.coverage_audit(REPO)
        self.assertTrue(res["ok"], res["errors"])
        s = res["summary"]
        self.assertEqual(s["personas"], 16)
        self.assertEqual(s["regions_covered"], 16)
        self.assertEqual(s["regulatory_inputs"], 18)
        self.assertEqual(s["required_regulatory_present"], 18)
        self.assertEqual(s["non_english_languages"], 8)
        self.assertEqual(s["non_english_tasks"], 100)
        self.assertEqual(s["non_english_tracks"], 10)
        for lang in ("de", "ja", "ko", "pt", "hi", "ar", "fr", "es"):
            self.assertGreaterEqual(s["prompt_languages"][lang], 10, lang)

    def _copy_catalogue(self, tmp: Path) -> Path:
        (tmp / "catalogue").mkdir(parents=True)
        for name in ("personas.json", "regulatory_inputs.json", "id_map.json"):
            shutil.copy(REPO / "catalogue" / name, tmp / "catalogue" / name)
        return tmp

    def test_detects_missing_persona_region(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._copy_catalogue(Path(td))
            doc = json.loads((root / "catalogue" / "personas.json").read_text())
            doc["personas"] = [p for p in doc["personas"] if p["slug"] != "japan-enterprise"]
            (root / "catalogue" / "personas.json").write_text(json.dumps(doc))
            res = global_coverage.coverage_audit(root)
            self.assertFalse(res["ok"])
            self.assertTrue(any("japan-enterprise" in e for e in res["errors"]), res["errors"])

    def test_detects_missing_regulatory_input(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._copy_catalogue(Path(td))
            doc = json.loads((root / "catalogue" / "regulatory_inputs.json").read_text())
            doc["inputs"] = [x for x in doc["inputs"] if x != "NIST AI RMF/800-53"]
            doc["matrix"]["columns"] = list(doc["inputs"])
            (root / "catalogue" / "regulatory_inputs.json").write_text(json.dumps(doc))
            res = global_coverage.coverage_audit(root)
            self.assertFalse(res["ok"])
            self.assertTrue(any("NIST AI RMF/800-53" in e for e in res["errors"]), res["errors"])

    def test_detects_language_shortage(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._copy_catalogue(Path(td))
            doc = json.loads((root / "catalogue" / "id_map.json").read_text())
            for t in doc["tasks"]:
                if t.get("prompt_language") == "ja":
                    t["prompt_language"] = "en"
            (root / "catalogue" / "id_map.json").write_text(json.dumps(doc))
            res = global_coverage.coverage_audit(root)
            self.assertFalse(res["ok"])
            self.assertTrue(any("prompt language ja" in e for e in res["errors"]), res["errors"])

    def test_cli_exit_zero(self):
        proc = subprocess.run([sys.executable, str(REPO / "harness" / "global_coverage.py"), str(REPO), "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["ok"])


class TestComplianceDoc(unittest.TestCase):
    def test_doc_states_rules_and_coverage(self):
        doc = (REPO / "docs" / "compliance.md").read_text(encoding="utf-8")
        for needle in (
            "Jira", "K-9", "Sentry", "LinkedIn", "LibreOffice", "Base USDC", "CloudFormation", "AutoLab", "Bake AI", "AppWorks", "evil.com",  # naming-lint: allow
            "REAL_DOMAIN_RE", "bench.test", "aws_*", "S3", "USDC", "UK financial services", "Japan", "South Korea", "Singapore", "Brazil", "Canada",  # naming-lint: allow
            "NIST AI RMF/800-53", "ISO 27001/SOC 2", "PDPA/PCI-DSS", "APPI", "PIPA", "LGPD/PIPEDA", "8 non-English languages", "LH-24",
        ):
            self.assertIn(needle, doc)


if __name__ == "__main__":
    unittest.main()
