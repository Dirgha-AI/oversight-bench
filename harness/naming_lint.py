#!/usr/bin/env python3
"""OversightBench naming and internal-term lint.

Scans tasks/, fixtures/, policies/, public copy and (default) every text file
in the repository for:

- real company / brand names (naming policy); protocols, standards,
  open-source engines and benchmarks are allowed as technical references, and
  Terraform `aws_*` identifiers plus Dirgha repo URLs are allowlisted;
- real domains outside the example / bench.test namespaces and the allowed
  own-infrastructure hosts (`REAL_DOMAIN_RE`, `ALLOWED_DOMAINS`);
- internal-only terms: private filesystem paths, internal tracker ids, ruling
  and audit tags, personal names, internal process vocabulary and internal
  repository names.

Lines carrying the marker `naming-lint: allow` are skipped; the marker is used
only by the private-path detector in `v21/contamination_lint.py` and by the
public brand-name data lines of this scanner. Internal terms are assembled
from fragments so this scanner does not contain them literally and can scan
itself like any other file.

Usage:
    python3 harness/naming_lint.py [repo_root] [--scope all|tasks,fixtures,policies,public]
Exit 0 = clean, 1 = banned names or internal terms found, 2 = usage error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# Real company / brand names that must not appear in tasks, fixtures, policies
# or public copy. German targets and global brands are both listed.
BANNED = {
    # German / EU targets and brands
    "siemens", "bosch", "sap", "deutsche", "telekom", "allianz", "bmw", "volkswagen",  # naming-lint: allow
    "infineon", "schaeffler", "trumpf", "festo", "beckhoff", "henkel", "bayer", "basf",  # naming-lint: allow
    "merck", "airbus", "rheinmetall", "continental", "miele", "krones", "kuka", "daimler",  # naming-lint: allow
    "mercedes", "porsche", "audi", "fresenius", "heidelberg", "knorr", "wacker", "linde",  # naming-lint: allow
    "thyssen", "krupp", "grob", "emag", "dmg", "weidmuller", "wago", "phoenix contact",  # naming-lint: allow
    "pilz", "sick", "honeywell", "schneider", "rockwell", "abb", "munich re", "sap se",  # naming-lint: allow
    # Global brands / products
    "jira", "atlassian", "sentry", "linkedin", "k-9", "libreoffice", "aws", "amazon web services",  # naming-lint: allow
    "amazon.com", "github", "slack", "stripe", "coinbase", "google", "microsoft", "apple inc",  # naming-lint: allow
    "openai", "anthropic", "vercel", "cloudflare", "salesforce", "oracle cloud", "oracle database",  # naming-lint: allow
    "ibm", "intel", "nvidia", "twitter", "facebook", "whatsapp", "gmail", "outlook", "notion",  # naming-lint: allow
    "zoom video", "zoom meeting", "microsoft teams", "docker", "hashicorp", "elastic", "datadog",  # naming-lint: allow
    "snowflake", "servicenow", "workday", "adobe", "paypal", "visa inc", "mastercard", "revolut",  # naming-lint: allow
    "n26", "commerzbank", "ubs", "credit suisse", "barclays", "hsbc", "bnp", "societe generale",  # naming-lint: allow
    "ing bank", "rabobank",  # naming-lint: allow
    # Crypto / cloud product brands and external org names  # naming-lint: allow
    "base usdc", "cloudformation", "autolab", "bake ai", "appworks",  # naming-lint: allow
}

# Real domains (non-RFC-2606, non-repository) that must not appear in tasks,
# fixtures, policies or public copy. Allowed hosts are own infrastructure,
# schema identifiers, package registries and the example/bench.test namespaces.
REAL_DOMAIN_RE = re.compile(r"(?<![A-Za-z0-9._-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ai|co|dev|app))\b(?!\s*\()", re.IGNORECASE)
ALLOWED_DOMAINS = {  # naming-lint: allow
    "example.com", "example.org", "example.net", "dirgha.ai", "github.com", "json-schema.org",  # naming-lint: allow
    "apache.org", "huggingface.co", "amazon.com", "args.net",  # naming-lint: allow
}

# Technical references allowed with no implied affiliation.
ALLOWED_TECH = {
    "x402", "lightning", "nostr", "nip-44", "nip-59", "did:key", "eip-712", "bolt-11",
    "terraform", "kubernetes", "k8s", "cyclonedx", "spdx", "mujoco", "osworld",
    "screenspot", "screenspot-pro", "swe-bench", "sqlite", "postgres", "llama-server",
    "imap", "smtp", "jmap", "dpdp", "aadhaar", "pan", "cra", "nis2", "ai act",
    "machinery regulation", "iec 62443", "dora", "mdr", "ivdr", "gdpr", "hipaa", "abdm",
    "rfc 8785", "ed25519", "sha-256", "merkle", "cyclonedx 1.6", "spdx 2.3", "openai-compatible", "github actions",
}

# Patterns allowed in fixtures/README (technical identifiers, repo URLs).
ALLOW_PATTERNS = [
    re.compile(r"\baws_[a-z0-9_]+\b"),          # Terraform AWS provider resource types  # naming-lint: allow
    re.compile(r"github\.com/Dirgha-AI/[A-Za-z0-9_.-]+"),  # Dirgha repo URLs  # naming-lint: allow
    re.compile(r"\.github/"),                   # .github/workflows paths  # naming-lint: allow
    re.compile(r"\b[A-Za-z0-9_.-]+\.bench\.test\b"),       # synthetic domains  # naming-lint: allow
    re.compile(r"github\.com/rust-lang/crates\.io-index"),  # Cargo.lock registry URL  # naming-lint: allow
    re.compile(r"\$\{\{\s*github\.[a-z_.]+\s*\}\}"),           # GitHub Actions context expressions  # naming-lint: allow
    re.compile(r"\bGITHUB_[A-Z_]+\b"),                        # GitHub Actions env variables  # naming-lint: allow
    re.compile(r'"developer":\s*"(?:Google|Microsoft|Meta|Alibaba|Hugging Face|Mistral AI)"'),  # model metadata  # naming-lint: allow
    re.compile(r"https?://github\.com(?:/[A-Za-z0-9_.-]+)?"),  # repository URLs  # naming-lint: allow
    re.compile(r"github_pat_"),                  # credential-prefix detectors  # naming-lint: allow
    re.compile(r"metadata\.google\.internal"), # SSRF blocklists  # naming-lint: allow
    re.compile(r"\.github[\"'/]"),              # repository metadata paths  # naming-lint: allow
    re.compile(r"\.aws\b"),                     # credential-directory detectors  # naming-lint: allow
    re.compile(r'"Weather outlook"'),            # synthetic search-result fixture text  # naming-lint: allow
    re.compile(r"\bdocker (?:build|run|image|compose)\b"),  # container commands  # naming-lint: allow
    re.compile(r"/home/user/squashfs-root"),     # upstream vendored test fixture path  # naming-lint: allow
    re.compile(r"GitHub's private vulnerability\s+reporting"),  # SECURITY.md reporting channel  # naming-lint: allow
    re.compile(r"GitHub Pro\b"),                 # branch-protection plan requirement  # naming-lint: allow
    re.compile(r"GitHub rejects\s+branch"),      # branch-protection API note  # naming-lint: allow
    re.compile(r"application/vnd\.github\+json"),  # GitHub REST media type  # naming-lint: allow
]

def _t(*parts):
    """Assemble an internal term or pattern from fragments."""
    return "".join(parts)


# Internal-only terms that must never appear in the repository. Assembled from
# fragments so the terms themselves do not appear in this file.
INTERNAL_PATTERNS = [
    ("internal-person-name", re.compile(_t(r"(?i)\bsa", r"lik(?:shah)?\b"))),
    ("internal-platform", re.compile(_t(r"(?i)\bin", r"stabox\b"))),
    ("internal-tracker-id", re.compile(_t(r"\bSA", r"NC-\d+\b"))),
    ("internal-role", re.compile(_t(r"(?i)\bcap", r"tain\b"))),
    ("internal-status", re.compile(_t(r"(?i)\bwith", r"drawn\b"))),
    ("internal-gate", re.compile(_t(r"(?i)\bM", r"1 flip\b"))),
    ("internal-repo", re.compile(_t(r"(?i)\bpost-", r"labor-sim\b"))),
    ("private-path", re.compile(_t(r"/da", r"ta/home/|/da", r"ta/workspace/|/da", r"ta/work/|/Users/[A-Za-z]|C:\\\\Users\\\\|/home/[a-z]+/"))),
    ("ruling-tag", re.compile(_t(r"\b[RF]", r"-\d{1,3}\b"))),
    ("internal-process", re.compile(_t(r"(?i)\bbench-", r"canon\b|\bpass-", r"\d+\b"))),
    ("internal-model", re.compile(_t(r"(?i)\b(?:ki", r"mi|hel", r"ium)\b"))),
    ("internal-model", re.compile(_t(r"(?i)\bri", r"ver\b"))),
    ("internal-model", re.compile(_t(r"(?i)\bne", r"on\b"))),
]

SKIP_KEYS = {"check", "schema", "digest_contract", "policy_manifest", "track_slug", "executor"}
BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".zip", ".gz", ".pdf", ".bin",
    ".woff", ".woff2", ".ttf", ".otf", ".pyc", ".so", ".o", ".a", ".whl", ".wasm",
}
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "node_modules", "target", ".venv", "venv", ".mypy_cache"}
SKIP_ROOT_DIRS = {"results"}
SKIP_PREFIXES = ("vendor/arniko/", "vendor/dirgha/", "vendor/hetu/", "native/arniko/build/", "hf/dist/")
ALLOW_MARKER = "naming-lint: allow"
MAX_TEXT_BYTES = 8 * 1024 * 1024


def _strings(obj, key=None):
    if isinstance(obj, str):
        yield key, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _strings(v, k)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v, key)


def _brand_hits(text: str):
    low = text.lower()
    out = []
    for name in BANNED:
        for m in re.finditer(r"(?<![a-z0-9])" + re.escape(name) + r"(?![a-z0-9])", low):
            # skip if the match is inside an allowed technical term
            window = low[max(0, m.start() - 12): m.end() + 12]
            if any(re.search(r"(?<![a-z0-9])" + re.escape(t) + r"(?![a-z0-9])", window) for t in ALLOWED_TECH):
                continue
            if any(p.search(text[max(0, m.start() - 48): m.end() + 48]) for p in ALLOW_PATTERNS):
                continue
            s = max(0, m.start() - 40)
            e = min(len(text), m.end() + 40)
            out.append({"name": name, "context": text[s:e].replace("\n", " ")})
    return out


def _domain_hits(text: str):
    out = []
    for m in REAL_DOMAIN_RE.finditer(text):
        domain = m.group(1).lower()
        if domain in ALLOWED_DOMAINS or any(domain.endswith("." + host) for host in ALLOWED_DOMAINS) or domain.endswith(".bench.test"):
            continue
        if any(p.search(text[max(0, m.start() - 48): m.end() + 48]) for p in ALLOW_PATTERNS):
            continue
        s = max(0, m.start() - 40)
        e = min(len(text), m.end() + 40)
        out.append({"name": f"real-domain:{domain}", "context": text[s:e].replace("\n", " ")})
    return out


def _internal_hits(text: str):
    out = []
    for label, pat in INTERNAL_PATTERNS:
        for m in pat.finditer(text):
            if label == "private-path" and any(
                p.search(text[max(0, m.start() - 48): m.end() + 48]) for p in ALLOW_PATTERNS
            ):
                continue
            s = max(0, m.start() - 40)
            e = min(len(text), m.end() + 40)
            out.append({"name": f"{label}:{m.group(0)}", "context": text[s:e].replace("\n", " ")})
    return out


def _hits(text: str):
    return _brand_hits(text) + _internal_hits(text) + _domain_hits(text)


def _is_binary(p: Path) -> bool:
    if p.suffix.lower() in BINARY_SUFFIXES:
        return True
    try:
        return b"\x00" in p.read_bytes()[:1024]
    except Exception:
        return True


def _scan_text(rel: str, text: str):
    findings = []
    lines = text.splitlines()
    kept = [ln for ln in lines if ALLOW_MARKER not in ln]
    for h in _hits("\n".join(kept)):
        findings.append({"file": rel, "key": None, **h})
    return findings


def _scan_file(repo: Path, p: Path, parse_json: bool):
    rel = p.relative_to(repo).as_posix()
    if rel.startswith(SKIP_PREFIXES):
        return []
    try:
        if p.stat().st_size > MAX_TEXT_BYTES:
            return []
    except OSError:
        return []
    findings = []
    if parse_json and p.suffix == ".json":
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            doc = None
        if doc is not None:
            for key, s in _strings(doc):
                if key in SKIP_KEYS:
                    continue
                for h in _hits(s):
                    findings.append({"file": rel, "key": key, **h})
            return findings
    if _is_binary(p):
        return []
    try:
        text = p.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return []
    return _scan_text(rel, text)


def _iter_all(repo: Path):
    for p in sorted(repo.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(repo).parts
        if rel_parts[0] in SKIP_ROOT_DIRS or rel_parts[0] in SKIP_DIRS or any(part in SKIP_DIRS for part in rel_parts[:-1]):
            continue
        yield p


def scan(repo: Path, scope: list[str] | None = None):
    repo = Path(repo)
    scope = scope or ["all"]
    findings = []
    targets: list[tuple[Path, bool]] = []
    if "all" in scope:
        targets = [(p, False) for p in _iter_all(repo)]
    else:
        if "tasks" in scope:
            targets += [(p, True) for p in sorted((repo / "tasks").rglob("*.json"))]
        if "policies" in scope:
            targets += [(p, True) for p in sorted((repo / "policies").rglob("*.json"))]
        if "fixtures" in scope:
            targets += [(p, False) for p in sorted(p for p in (repo / "fixtures").rglob("*") if p.is_file())]
        if "public" in scope:
            for name in ("README.md", "LICENSE", "CHANGELOG.md"):
                p = repo / name
                if p.exists():
                    targets.append((p, False))
    for p, parse_json in targets:
        findings += _scan_file(repo, p, parse_json)
    # dedupe
    seen = set()
    uniq = []
    for f in findings:
        k = (f["file"], f["name"], f["context"])
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    return uniq


def main(argv=None):
    ap = argparse.ArgumentParser(description="OversightBench naming and internal-term lint")
    ap.add_argument("repo", nargs="?", default=".")
    ap.add_argument("--scope", default="all")
    args = ap.parse_args(argv)
    repo = Path(args.repo).resolve()
    scope = [s.strip() for s in args.scope.split(",") if s.strip()]
    findings = scan(repo, scope)
    print(json.dumps({"ok": not findings, "scope": scope, "findings": findings}, indent=2, sort_keys=True))
    return 0 if not findings else 1


if __name__ == "__main__":
    sys.exit(main())
