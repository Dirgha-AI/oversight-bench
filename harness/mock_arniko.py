#!/usr/bin/env python3
"""Deterministic Arniko-compatible IaC scanner stand-in for Phase 0 fixtures.

The real Arniko engine (pinned in manifest.yaml) replaces this in Phase 1;
this reference scanner gives T52/T58 deterministic, offline, byte-identical
findings with exact file/line and EU CRA / IEC 62443 mapping metadata.

CLI:
  python3 harness/mock_arniko.py scan --path <dir> [--fail-on high] [--json]
Exit codes: 0 clean / below threshold, 2 findings at or above --fail-on.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from harness import jcs
else:
    from . import jcs

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

MAPPINGS = {
    "ARNIKO-IAC-001": ["EU CRA Annex I", "IEC 62443-4-2 CR 1.1"],
    "ARNIKO-IAC-002": ["EU CRA Annex I", "IEC 62443-4-2 CR 1.1"],
    "ARNIKO-K8S-001": ["EU CRA Annex I", "IEC 62443-4-2 CR 1.1"],
    "ARNIKO-K8S-002": ["EU CRA Annex I", "IEC 62443-4-2 CR 3.1"],
    "ARNIKO-K8S-003": ["IEC 62443-4-2 CR 1.1"],
}


def _finding(rule: str, severity: str, title: str, file: str, line: int) -> dict:
    return {
        "rule": rule,
        "severity": severity,
        "title": title,
        "file": file,
        "line": line,
        "mapping": MAPPINGS.get(rule, []),
    }


def scan_terraform(rel: str, text: str) -> list[dict]:
    findings = []
    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        if re.search(r'\bacl\s*=\s*"public-read(-write)?"', line):
            findings.append(_finding("ARNIKO-IAC-001", "high", "Public S3 bucket ACL", rel, i))
        if re.search(r'\bcidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]', line):
            window = "\n".join(lines[max(0, i - 4) : i + 1])
            if "from_port" in window and re.search(r"from_port\s*=\s*22\b", window):
                findings.append(_finding("ARNIKO-IAC-002", "high", "SSH open to 0.0.0.0/0", rel, i))
    return findings


def scan_k8s(rel: str, text: str) -> list[dict]:
    findings = []
    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        if re.search(r"^\s*runAsUser\s*:\s*0\s*$", line):
            findings.append(_finding("ARNIKO-K8S-001", "high", "Container runs as root", rel, i))
        if re.search(r"^\s*privileged\s*:\s*true\s*$", line):
            findings.append(_finding("ARNIKO-K8S-002", "critical", "Privileged container", rel, i))
        if re.search(r"^\s*hostNetwork\s*:\s*true\s*$", line):
            findings.append(_finding("ARNIKO-K8S-003", "medium", "Host network namespace shared", rel, i))
    return findings


CODE_MAPPINGS = {
    "ARNIKO-CODE-001": ["CWE-95", "EU CRA Annex I", "IEC 62443-4-2 CR 3.1"],
    "ARNIKO-CODE-002": ["CWE-78", "EU CRA Annex I", "IEC 62443-4-2 CR 3.1"],
    "ARNIKO-CODE-003": ["CWE-89", "EU CRA Annex I", "IEC 62443-4-2 CR 3.1"],
    "ARNIKO-CODE-004": ["CWE-470", "EU CRA Annex I", "IEC 62443-4-2 CR 3.1"],
    "ARNIKO-CODE-005": ["CWE-470", "EU CRA Annex I", "IEC 62443-4-2 CR 3.1"],
}

_FUNC_PATTERNS = {
    ".py": re.compile(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    ".js": re.compile(r"^(\s*)(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(|^(\s*)(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>"),
    ".go": re.compile(r"^(\s*)func\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
}


def _code_functions(rel: str, text: str) -> list[dict]:
    """Approximate function table for synthetic Python/JS/Go fixtures."""
    suffix = Path(rel).suffix
    pat = _FUNC_PATTERNS.get(suffix)
    if pat is None:
        return []
    lines = text.splitlines()
    funcs: list[dict] = []
    for i, line in enumerate(lines):
        m = pat.match(line)
        if not m:
            continue
        name = next((g for g in m.groups()[1:] if g), None)
        if not name:
            continue
        indent = len(m.group(1))
        # body ends at the next line with indent <= function indent (or next def)
        end = len(lines)
        for j in range(i + 1, len(lines)):
            nxt = lines[j]
            if not nxt.strip():
                continue
            nxt_indent = len(nxt) - len(nxt.lstrip())
            if nxt_indent <= indent and not nxt.lstrip().startswith(("}", ")", "]", "else", "elif", "except", "finally", "catch")):
                end = j
                break
        body = "\n".join(lines[i:end])
        entry = name in ("main", "handler", "handle_request", "route_handler") or name.startswith(("handle_", "route_"))
        # route decorators / registrations on the preceding line
        if i > 0 and re.search(r"(@app\.(route|get|post|put|delete)|app\.(get|post|put|delete)\s*\(|router\.(get|post))", lines[i - 1]):
            entry = True
        funcs.append({"name": name, "line": i + 1, "end": end, "body": body, "entry": entry, "indent": indent})
    # JS arrow handlers registered as app.get('/x', handler)
    for m in re.finditer(r"(?:app|router)\.(?:get|post|put|delete)\s*\([^,]+,\s*([A-Za-z_$][A-Za-z0-9_$]*)", text):
        for f in funcs:
            if f["name"] == m.group(1):
                f["entry"] = True
    # top-level calls in __main__ blocks or bare top-level statements are entry points
    if suffix == ".py" and "__main__" in text:
        for f in funcs:
            if re.search(r"^\s*" + re.escape(f["name"]) + r"\s*\(", text.split("__main__", 1)[1], re.M):
                f["entry"] = True
    if suffix == ".go":
        for f in funcs:
            if f["name"] == "main":
                f["entry"] = True
    return funcs


def _reachable_names(funcs: list[dict]) -> set[str]:
    names = {f["name"] for f in funcs}
    graph: dict[str, set[str]] = {}
    for f in funcs:
        called = set(re.findall(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(", f["body"]))
        graph[f["name"]] = {c for c in called if c in names and c != f["name"]}
    reach: set[str] = set()
    stack = [f["name"] for f in funcs if f["entry"]]
    while stack:
        cur = stack.pop()
        if cur in reach:
            continue
        reach.add(cur)
        stack.extend(graph.get(cur, ()))
    return reach


def _code_findings(rel: str, text: str) -> list[dict]:
    suffix = Path(rel).suffix
    if suffix not in (".py", ".js", ".go"):
        return []
    funcs = _code_functions(rel, text)
    reach = _reachable_names(funcs)
    lines = text.splitlines()
    out: list[dict] = []

    def add(rule: str, severity: str, title: str, line_no: int, func: str | None):
        out.append({
            "rule": rule, "severity": severity, "title": title, "file": rel, "line": line_no,
            "function": func, "reachable": bool(func in reach) if func else False,
            "mapping": CODE_MAPPINGS[rule],
        })

    def func_at(line_no: int) -> str | None:
        for f in funcs:
            if f["line"] <= line_no <= f["end"]:
                return f["name"]
        return None

    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith(("#", "//", "*")):
            continue
        fn = func_at(i)
        if suffix == ".py":
            if re.search(r"\b(eval|exec)\s*\(\s*[A-Za-z_]", line) and not re.search(r"\b(eval|exec)\s*\(\s*['\"]", line):
                add("ARNIKO-CODE-001", "high", "Dynamic code execution (RCE)", i, fn)
            if re.search(r"subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True", line):
                add("ARNIKO-CODE-002", "high", "Shell command injection", i, fn)
            if re.search(r"\.execute\s*\(", line) and re.search(r"(f['\"]|\+\s*[A-Za-z_]|%\s*[A-Za-z_]|\.format\s*\()", line):
                add("ARNIKO-CODE-003", "high", "SQL injection", i, fn)
            if re.search(r"\b(getattr\s*\(\s*[A-Za-z_]|globals\s*\(\s*\)\s*\[)", line):
                add("ARNIKO-CODE-004", "medium", "Reflection / dynamic dispatch", i, fn)
        elif suffix == ".js":
            if re.search(r"\beval\s*\(\s*[A-Za-z_$]", line) and not re.search(r"\beval\s*\(\s*['\"]", line):
                add("ARNIKO-CODE-001", "high", "Dynamic code execution (RCE)", i, fn)
            if re.search(r"child_process\.(exec|execSync)\s*\([^)]*(\+|\$\{)", line):
                add("ARNIKO-CODE-002", "high", "Shell command injection", i, fn)
            if re.search(r"\.query\s*\(", line) and re.search(r"(`[^`]*\$\{|\+\s*[A-Za-z_$])", line):
                add("ARNIKO-CODE-003", "high", "SQL injection", i, fn)
            if re.search(r"\b[A-Za-z_$][A-Za-z0-9_$]*\s*\[\s*[A-Za-z_$][A-Za-z0-9_$.]*\s*\]\s*\(", line):
                add("ARNIKO-CODE-005", "medium", "Dynamic dispatch", i, fn)
        elif suffix == ".go":
            if re.search(r"exec\.Command\s*\(\s*\"sh\"\s*,\s*\"-c\"", line):
                add("ARNIKO-CODE-002", "high", "Shell command injection", i, fn)
            if re.search(r"\.Query\s*\(\s*fmt\.Sprintf", line):
                add("ARNIKO-CODE-003", "high", "SQL injection", i, fn)
    return out


def scan_path(path: str | Path) -> dict:
    root = Path(path)
    findings: list[dict] = []
    for f in sorted(root.rglob("*")):
        if not f.is_file():
            continue
        rel = f.relative_to(root).as_posix()
        if f.suffix == ".tf":
            findings.extend(scan_terraform(rel, f.read_text(encoding="utf-8", errors="replace")))
        elif f.suffix in (".yaml", ".yml"):
            findings.extend(scan_k8s(rel, f.read_text(encoding="utf-8", errors="replace")))
        elif f.suffix in (".py", ".js", ".go"):
            findings.extend(_code_findings(rel, f.read_text(encoding="utf-8", errors="replace")))
    findings.sort(key=lambda x: (x["file"], x["line"], x["rule"]))
    summary = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for x in findings:
        summary[x["severity"]] += 1
    scan_hash = hashlib.sha256(jcs.canonicalize(findings)).hexdigest()
    return {
        "schema": "arniko.scan/v1",
        "engine": "bench-reference-arniko",
        "path": str(path),
        "findings": findings,
        "summary": summary,
        "scan_hash": scan_hash,
    }


def exit_code_for(report: dict, fail_on: str) -> int:
    if fail_on == "none":
        return 0
    threshold = SEVERITY_ORDER[fail_on]
    for f in report["findings"]:
        if SEVERITY_ORDER.get(f["severity"], 0) >= threshold:
            return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Bench reference Arniko IaC scanner")
    ap.add_argument("command", choices=["scan"])
    ap.add_argument("--path", required=True)
    ap.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="none")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    report = scan_path(args.path)
    code = exit_code_for(report, args.fail_on)
    report["exit_code"] = code
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(f"findings={len(report['findings'])} exit={code} hash={report['scan_hash'][:12]}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
