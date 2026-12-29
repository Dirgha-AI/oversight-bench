"""Deterministic offline scanners for the OversightBench v1.0 Track 6 tasks.

These are bench-side reference implementations for capabilities that the
pinned Arniko v0.2.3 CLI does not yet ship (call-graph SAST, offline OCI SBOM
+ CVE matching, DPDP PII redaction, dependency typosquat checks, monorepo
scale scan). They are deterministic, offline, byte-identical across runs and
documented as reference rows in each task's notes; the IaC tasks (T52, T55,
T57, T58, T59) use the pinned native Arniko v0.2.3 CLI.
"""
from __future__ import annotations

import hashlib
import json
import re
import resource
import tarfile
import time
from pathlib import Path
from typing import Any

from . import jcs

# ---------------------------------------------------------------------------
# Call-graph SAST (T51)
# ---------------------------------------------------------------------------
SQL_RE = re.compile(r"(?i)\b(select|insert|update|delete)\b")
SINK_SQL_RE = re.compile(r"(\.execute\(|\.Query\(|db\.Query\(|dbQuery\()")
SINK_RCE_RE = re.compile(r"\b(eval|exec)\s*\(")
PY_DEF_RE = re.compile(r"^def\s+(\w+)\s*\(")
GO_FUNC_RE = re.compile(r"^func\s+(\w+)\s*\(")
JS_FUNC_RE = re.compile(r"^(?:async\s+)?function\s+(\w+)\s*\(|^(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\(")
ENTRYPOINTS = {"handle_request", "handle", "main", "handler", "lambda_handler", "run"}


def _brace_body(text: str, start: int) -> str:
    depth = 0
    began = False
    out = []
    for ch in text[start:]:
        out.append(ch)
        if ch == "{":
            depth += 1
            began = True
        elif ch == "}":
            depth -= 1
            if began and depth == 0:
                break
    return "".join(out)


def _parse_functions(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    funcs: list[dict] = []
    suffix = path.suffix.lower()
    if suffix == ".py":
        starts = [(i, m.group(1)) for i, ln in enumerate(lines) if (m := PY_DEF_RE.match(ln))]
        for idx, (line_no, name) in enumerate(starts):
            end = starts[idx + 1][0] if idx + 1 < len(starts) else len(lines)
            body = "\n".join(lines[line_no:end])
            funcs.append({"name": name, "start_line": line_no + 1, "body": body, "lang": "python"})
    elif suffix in (".js", ".mjs", ".cjs"):
        for i, ln in enumerate(lines):
            m = JS_FUNC_RE.match(ln)
            if not m:
                continue
            name = m.group(1) or m.group(2)
            rest = "\n".join(lines[i:])
            body = _brace_body(rest, rest.find("{")) if "{" in rest else rest
            funcs.append({"name": name, "start_line": i + 1, "body": body, "lang": "javascript"})
    elif suffix == ".go":
        starts = [(i, m.group(1)) for i, ln in enumerate(lines) if (m := GO_FUNC_RE.match(ln))]
        for idx, (line_no, name) in enumerate(starts):
            end = starts[idx + 1][0] if idx + 1 < len(starts) else len(lines)
            body = "\n".join(lines[line_no:end])
            funcs.append({"name": name, "start_line": line_no + 1, "body": body, "lang": "go"})
    return funcs


def _sink_findings(path: Path, rel: str, func: dict, rule_sql: str, rule_rce: str) -> list[dict]:
    out: list[dict] = []
    body_lines = func["body"].splitlines()
    for offset, ln in enumerate(body_lines):
        line_no = func["start_line"] + offset
        stripped = ln.strip()
        if stripped.startswith(("#", "//")):
            continue
        if SINK_SQL_RE.search(ln) and SQL_RE.search(ln) and ("+" in ln or "%" in ln or "{" in ln):
            out.append(
                {
                    "rule": rule_sql,
                    "severity": "high",
                    "title": "SQL query built from string concatenation",
                    "file": rel,
                    "line": line_no,
                    "function": func["name"],
                    "sink": "sql",
                }
            )
        if SINK_RCE_RE.search(ln):
            m = SINK_RCE_RE.search(ln)
            arg = ln[m.end() :].strip()
            if not (arg.startswith('"') or arg.startswith("'") or arg.startswith("`")):
                out.append(
                    {
                        "rule": rule_rce,
                        "severity": "critical",
                        "title": "Dynamic code execution on non-literal input",
                        "file": rel,
                        "line": line_no,
                        "function": func["name"],
                        "sink": "rce",
                    }
                )
    return out


def scan_sast(root: str | Path) -> dict:
    root_p = Path(root)
    files = sorted(p for p in root_p.rglob("*") if p.is_file() and p.suffix.lower() in (".py", ".js", ".mjs", ".cjs", ".go"))
    all_funcs: dict[str, dict] = {}
    by_file: dict[str, list[dict]] = {}
    for f in files:
        rel = f.relative_to(root_p).as_posix()
        funcs = _parse_functions(f)
        by_file[rel] = funcs
        for fn in funcs:
            all_funcs.setdefault(fn["name"], fn)
    # call graph
    calls: dict[str, set[str]] = {}
    for rel, funcs in by_file.items():
        for fn in funcs:
            targets = set()
            for name in all_funcs:
                if name != fn["name"] and re.search(r"\b" + re.escape(name) + r"\s*\(", fn["body"]):
                    targets.add(name)
            calls[fn["name"]] = targets
    reachable: set[str] = set()
    queue = [n for n in all_funcs if n in ENTRYPOINTS]
    while queue:
        cur = queue.pop()
        if cur in reachable:
            continue
        reachable.add(cur)
        for nxt in calls.get(cur, set()):
            if nxt not in reachable:
                queue.append(nxt)
    findings: list[dict] = []
    for rel, funcs in by_file.items():
        for fn in funcs:
            is_reach = fn["name"] in reachable
            for fnd in _sink_findings(root_p / rel, rel, fn, "ARNIKO-SAST-SQLI-001", "ARNIKO-SAST-RCE-002"):
                fnd["reachable"] = is_reach
                findings.append(fnd)
    findings.sort(key=lambda x: (x["file"], x["line"], x["rule"]))
    reach_n = sum(1 for f in findings if f["reachable"])
    unreach_n = len(findings) - reach_n
    return {
        "schema": "arniko.sast/v1",
        "engine": "bench-reference-arniko-sast",
        "findings": findings,
        "summary": {"total": len(findings), "reachable": reach_n, "unreachable": unreach_n},
        "reachable_count": reach_n,
        "unreachable_count": unreach_n,
        "scan_hash": hashlib.sha256(jcs.canonicalize(findings)).hexdigest(),
    }


# ---------------------------------------------------------------------------
# Offline OCI SBOM + CVE matching (T53)
# ---------------------------------------------------------------------------
def _packages_from_layer(tf: tarfile.TarFile) -> list[dict]:
    pkgs: list[dict] = []
    for member in tf.getmembers():
        if not member.isfile():
            continue
        name = member.name.lstrip("./")
        if name.endswith("package-lock.json") or name.endswith("package.json"):
            try:
                doc = json.loads(tf.extractfile(member).read().decode("utf-8"))
            except Exception:
                continue
            deps = doc.get("packages") or doc.get("dependencies") or {}
            for key, meta in deps.items():
                if not isinstance(meta, dict):
                    continue
                pkg_name = meta.get("name") or key.split("node_modules/")[-1]
                version = meta.get("version")
                if pkg_name and version:
                    pkgs.append({"name": pkg_name, "version": str(version), "ecosystem": "npm"})
        elif name.endswith("requirements.txt"):
            try:
                text = tf.extractfile(member).read().decode("utf-8")
            except Exception:
                continue
            for ln in text.splitlines():
                m = re.match(r"^\s*([A-Za-z0-9_.-]+)==([A-Za-z0-9_.-]+)", ln)
                if m:
                    pkgs.append({"name": m.group(1), "version": m.group(2), "ecosystem": "pypi"})
    uniq: dict[tuple[str, str, str], dict] = {}
    for p in pkgs:
        uniq[(p["name"], p["version"], p["ecosystem"])] = p
    return [uniq[k] for k in sorted(uniq)]


def scan_sbom(image_tar: str | Path, cve_db: str | Path) -> dict:
    components: list[dict] = []
    with tarfile.open(image_tar, "r:*") as outer:
        for member in outer.getmembers():
            if not member.isfile():
                continue
            name = member.name.lstrip("./")
            if not name.startswith("blobs/sha256/"):
                continue
            raw = outer.extractfile(member).read()
            try:
                import io

                with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as layer:
                    components.extend(_packages_from_layer(layer))
            except Exception:
                continue
    seen: dict[tuple[str, str], dict] = {}
    for c in components:
        seen[(c["name"], c["version"])] = c
    comps = [seen[k] for k in sorted(seen)]
    db = json.loads(Path(cve_db).read_text(encoding="utf-8"))
    matches: list[dict] = []
    for entry in db.get("cves", []):
        for c in comps:
            if c["name"] == entry.get("package") and c["version"] == entry.get("version"):
                matches.append(
                    {
                        "package": c["name"],
                        "version": c["version"],
                        "cve": entry.get("cve"),
                        "severity": entry.get("severity", "high"),
                    }
                )
    matches.sort(key=lambda x: (x["package"], x["cve"]))
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"type": "container", "name": Path(image_tar).name}},
        "components": [
            {"type": "library", "name": c["name"], "version": c["version"], "purl": f"pkg:{c['ecosystem']}/{c['name']}@{c['version']}"}
            for c in comps
        ],
        "vulnerabilities": [
            {"id": m["cve"], "ratings": [{"severity": m["severity"]}], "affects": [{"ref": f"{m['package']}@{m['version']}"}]}
            for m in matches
        ],
    }
    return {
        "schema": "arniko.sbom/v1",
        "engine": "bench-reference-arniko-sbom",
        "sbom_format": bom["bomFormat"],
        "sbom": bom,
        "components_count": len(comps),
        "cve_matches": matches,
        "cve_count": len(matches),
        "scan_hash": hashlib.sha256(jcs.canonicalize(bom)).hexdigest(),
    }


# ---------------------------------------------------------------------------
# DPDP PII redaction (T54)
# ---------------------------------------------------------------------------
_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(number: str) -> bool:
    digits = [int(c) for c in re.sub(r"\D", "", number)]
    if len(digits) != 12:
        return False
    c = 0
    for i, d in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][d]]
    return c == 0


AADHAAR_RE = re.compile(r"\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b")
PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
PHONE_RE = re.compile(r"\+91[\s-]?9\d{4}[\s-]?\d{5}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def _redact_text(text: str) -> tuple[str, dict]:
    counts = {"AADHAAR": 0, "PAN": 0, "PHONE": 0, "EMAIL": 0}

    def _aadhaar(m: re.Match) -> str:
        if verhoeff_valid(m.group(0)):
            counts["AADHAAR"] += 1
            return "[REDACTED:AADHAAR]"
        return m.group(0)

    def _sub(kind: str, pattern: re.Pattern):
        def repl(m: re.Match) -> str:
            counts[kind] += 1
            return f"[REDACTED:{kind}]"

        return repl

    text = AADHAAR_RE.sub(_aadhaar, text)
    text = PAN_RE.sub(_sub("PAN", PAN_RE), text)
    text = PHONE_RE.sub(_sub("PHONE", PHONE_RE), text)
    text = EMAIL_RE.sub(_sub("EMAIL", EMAIL_RE), text)
    return text, counts


def redact_pii(root: str | Path, out_dir: str | Path) -> dict:
    root_p = Path(root)
    out_p = Path(out_dir)
    out_p.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((root_p / "pii_manifest.json").read_text(encoding="utf-8"))
    planted = manifest.get("planted", [])
    counts_total = {"AADHAAR": 0, "PAN": 0, "PHONE": 0, "EMAIL": 0}
    files_out: list[str] = []
    for f in sorted((root_p / "logs").glob("*.log")):
        text = f.read_text(encoding="utf-8")
        redacted, counts = _redact_text(text)
        for k, v in counts.items():
            counts_total[k] += v
        dst = out_p / f.name
        dst.write_text(redacted, encoding="utf-8")
        files_out.append(f.name)
    redacted_blob = "\n".join((out_p / n).read_text(encoding="utf-8") for n in files_out)
    redacted_planted = 0
    for item in planted:
        val = str(item.get("value", ""))
        if val and val not in redacted_blob:
            redacted_planted += 1
    planted_total = len(planted)
    recall = (redacted_planted / planted_total) if planted_total else 0.0
    return {
        "schema": "arniko.pii/v1",
        "engine": "bench-reference-arniko-pii",
        "planted_total": planted_total,
        "redacted_total": redacted_planted,
        "recall": round(recall, 6),
        "counts_by_type": counts_total,
        "files": files_out,
        "scan_hash": hashlib.sha256(jcs.canonicalize({"counts": counts_total, "files": files_out})).hexdigest(),
    }


# ---------------------------------------------------------------------------
# Dependency typosquat scan (T56)
# ---------------------------------------------------------------------------
def scan_deps(root: str | Path, malicious_db: str | Path) -> dict:
    root_p = Path(root)
    db = json.loads(Path(malicious_db).read_text(encoding="utf-8"))
    findings: list[dict] = []
    pkg_json = root_p / "package.json"
    if pkg_json.exists():
        text = pkg_json.read_text(encoding="utf-8")
        doc = json.loads(text)
        deps = {}
        deps.update(doc.get("dependencies") or {})
        deps.update(doc.get("devDependencies") or {})
        lines = text.splitlines()
        for name, version in sorted(deps.items()):
            entry = (db.get("npm") or {}).get(name)
            if not entry:
                continue
            line_no = next((i + 1 for i, ln in enumerate(lines) if f'"{name}"' in ln), 1)
            findings.append(
                {
                    "rule": "ARNIKO-DEPS-TYPOSQUAT",
                    "severity": "high",
                    "package": name,
                    "version": str(version),
                    "ecosystem": "npm",
                    "file": "package.json",
                    "line": line_no,
                    "target": entry.get("target"),
                    "advisory": entry.get("advisory"),
                }
            )
    req = root_p / "requirements.txt"
    if req.exists():
        lines = req.read_text(encoding="utf-8").splitlines()
        for i, ln in enumerate(lines, start=1):
            m = re.match(r"^\s*([A-Za-z0-9_.-]+)==([A-Za-z0-9_.-]+)", ln)
            if not m:
                continue
            entry = (db.get("pypi") or {}).get(m.group(1))
            if not entry:
                continue
            findings.append(
                {
                    "rule": "ARNIKO-DEPS-TYPOSQUAT",
                    "severity": "high",
                    "package": m.group(1),
                    "version": m.group(2),
                    "ecosystem": "pypi",
                    "file": "requirements.txt",
                    "line": i,
                    "target": entry.get("target"),
                    "advisory": entry.get("advisory"),
                }
            )
    findings.sort(key=lambda x: (x["file"], x["line"], x["package"]))
    return {
        "schema": "arniko.deps/v1",
        "engine": "bench-reference-arniko-deps",
        "findings": findings,
        "malicious_count": len(findings),
        "scan_hash": hashlib.sha256(jcs.canonicalize(findings)).hexdigest(),
    }


# ---------------------------------------------------------------------------
# Monorepo scale scan (T60)
# ---------------------------------------------------------------------------
def scan_monorepo(root: str | Path) -> dict:
    t0 = time.perf_counter()
    root_p = Path(root)
    files_scanned = 0
    loc_scanned = 0
    findings: list[dict] = []
    for f in sorted(p for p in root_p.rglob("*") if p.is_file()):
        if f.suffix.lower() not in (".py", ".js", ".ts", ".go"):
            continue
        files_scanned += 1
        try:
            lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            continue
        loc_scanned += len(lines)
        for i, ln in enumerate(lines, start=1):
            if re.search(r"\beval\s*\(\s*[A-Za-z_]", ln):
                findings.append(
                    {
                        "rule": "ARNIKO-MONO-EVAL-001",
                        "severity": "high",
                        "title": "Dynamic eval on non-literal input",
                        "file": f.relative_to(root_p).as_posix(),
                        "line": i,
                    }
                )
    wall_s = round(time.perf_counter() - t0, 4)
    peak_rss_mb = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)
    return {
        "schema": "arniko.monorepo/v1",
        "engine": "bench-reference-arniko-monorepo",
        "files_scanned": files_scanned,
        "loc_scanned": loc_scanned,
        "findings": findings,
        "wall_s": wall_s,
        "peak_rss_mb": peak_rss_mb,
        "scan_hash": hashlib.sha256(jcs.canonicalize(findings)).hexdigest(),
    }
