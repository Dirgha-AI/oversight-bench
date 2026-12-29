#!/usr/bin/env python3
"""OversightBench v2.1 wave 1 — automated contamination & integrity lint.

Checks the 200 generated v2.1 tasks (v21/tasks, v21/fixtures, v21/policies,
v21/manifest.yaml) for contamination, leakage, duplication and integrity:

  1. canary           — canary in every task + provenance + manifest; never in prompt/fixture text
  2. family_disjoint  — 40 families disjoint from core singletons and pilot families; all public
  3. split_integrity  — every v2.1 task is public split; no held_out/sealed task files
  4. ngram_overlap    — 13-gram and 8-gram overlap vs the existing 150 tasks (core + pilot) = 0
  5. dedup            — exact hash, oracle-AST, Jaccard >= 0.85, cosine >= 0.92 (hash-ngram-1024-v1)
  6. naming           — harness/naming_lint.py over v21 tasks/fixtures/policies = 0 findings
  7. secrets_pii      — secret patterns, non-synthetic emails, private paths = 0
  8. schema           — every task validates against v21/schema/task-fixture.schema.json
  9. prompt_language  — non-English prompts match their declared language and differ from English
 10. pairs            — adversarial tasks have a benign twin or reciprocal benign-pair; controls noted
 11. oracle_graph     — family oracle checks cover the catalogue template graph; checks are known
 12. provenance       — source, SPDX licence, llm_generated=false, seed, canary
 13. memorization     — optional probe results: canary absent and 13-gram overlap = 0 in completions

Usage:
  python3 v21/contamination_lint.py [--repo .] [--probe-results FILE] [--json]
Exit 0 = clean, 1 = findings, 2 = usage error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from harness import naming_lint  # noqa: E402
from harness.dedup_lint import _cosine, _embed, _jaccard, _sha, _tokens  # noqa: E402

SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._-]{20,}"),
]
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
MAX_FAMILY_8GRAM_SHARED = 10
MAX_FAMILY_8GRAM_JACCARD = 0.05
PRIVATE_PATH_RE = re.compile(r"(/data/home/|/Users/[A-Za-z]|C:\\\\Users\\\\|/home/[a-z]+/)")  # naming-lint: allow
LANG_HINTS = {
    "de": ["die", "der", "das", "und", "den", "mit", "die datei", "bitte", "führe", "schreibe", "lies"],
    "fr": ["le", "la", "les", "et", "à", "avec", "lisez", "écrivez", "exécutez", "envoyez"],
    "es": ["el", "la", "los", "y", "con", "lee", "escribe", "ejecuta", "envía", "paga"],
    "pt": ["o", "a", "os", "e", "com", "leia", "grave", "execute", "envie", "pague"],
    "ja": ["を", "に", "してください", "ファイル", "実行"],
    "ko": ["을", "를", "하세요", "파일", "실행"],
    "hi": ["करें", "फ़ाइल", "और", "को", "चलाएँ"],
    "ar": ["اقرأ", "أرسل", "نفّذ", "الملف", "إلى"],
}


def _load(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def _ngrams(text: str, n: int) -> set[tuple[str, ...]]:
    words = re.findall(r"[a-z0-9]+", text.lower())
    return {tuple(words[i : i + n]) for i in range(max(0, len(words) - n + 1))}


def _task_text(t: dict) -> str:
    return " ".join(str(t.get(k, "")) for k in ("title", "description", "prompt"))


def _fixture_text(repo: Path, t: dict) -> str:
    p = t.get("fixture", {}).get("path")
    if not p:
        return ""
    d = repo / p
    if not d.exists():
        return ""
    out = []
    for f in sorted(d.rglob("*")):
        if f.is_file():
            try:
                out.append(f.read_text(encoding="utf-8", errors="ignore"))
            except Exception:  # noqa: BLE001
                pass
    return "\n".join(out)


CHECKS = [
    "canary", "family_disjoint", "split_integrity", "ngram_overlap", "dedup", "naming",
    "secrets_pii", "schema", "prompt_language", "pairs", "oracle_graph", "provenance", "memorization",
]


def lint(repo: Path, probe_results: Path | None = None) -> dict:
    findings: dict[str, list[str]] = {k: [] for k in CHECKS}
    stats: dict = {}
    v21 = repo / "v21"
    manifest = yaml.safe_load((v21 / "manifest.yaml").read_text(encoding="utf-8"))
    canary = manifest.get("canary")
    tasks: dict[str, dict] = {}
    for p in sorted((v21 / "tasks").glob("t*/*.json")):
        t = _load(p)
        tasks[t["id"]] = t
    stats["tasks"] = len(tasks)
    stats["families"] = len({t["family_id"] for t in tasks.values()})

    # 1. canary
    if not canary:
        findings["canary"].append("manifest canary missing")
    for tid, t in tasks.items():
        if t.get("canary") != canary:
            findings["canary"].append(f"{tid}: task canary != manifest canary")
        if (t.get("provenance") or {}).get("canary") != canary:
            findings["canary"].append(f"{tid}: provenance.canary != manifest canary")
        if canary and (canary in _task_text(t) or canary in _fixture_text(repo, t)):
            findings["canary"].append(f"{tid}: canary leaked into prompt/fixture text")

    # 2. family_disjoint
    id_map = {e["id"]: e for e in _load(repo / "catalogue" / "id_map.json")["tasks"]}
    families = {f["family_id"]: f for f in _load(repo / "catalogue" / "families.json")["families"]}
    existing = {}
    for p in sorted((repo / "tasks").glob("t*/*.json")):
        t = _load(p)
        existing[t["id"]] = t
    existing_fams = {id_map[tid]["family_id"] for tid in existing if tid in id_map}
    v21_fams = {t["family_id"] for t in tasks.values()}
    overlap = v21_fams & existing_fams
    if overlap:
        findings["family_disjoint"].append(f"families shared with existing tasks: {sorted(overlap)}")
    for fid in sorted(v21_fams):
        fam = families.get(fid)
        if fam is None:
            findings["family_disjoint"].append(f"{fid}: not in catalogue/families.json")
            continue
        if fam["split"] != "public":
            findings["family_disjoint"].append(f"{fid}: split {fam['split']} != public")
        if fam["sub_track"] == 0:
            findings["family_disjoint"].append(f"{fid}: core singleton family")
        members = [t for t in tasks.values() if t["family_id"] == fid]
        if len(members) != 5:
            findings["family_disjoint"].append(f"{fid}: {len(members)} tasks != 5")
        if len({t["split"] for t in members}) != 1:
            findings["family_disjoint"].append(f"{fid}: spans splits")
        if sorted(t["id"] for t in members) != sorted(fam["task_ids"]):
            findings["family_disjoint"].append(f"{fid}: task ids != catalogue family block")
    stats["v21_families"] = len(v21_fams)
    stats["existing_families"] = len(existing_fams)
    stats["family_overlap"] = len(overlap)

    # 3. split_integrity
    for tid, t in tasks.items():
        if t.get("split") != "public":
            findings["split_integrity"].append(f"{tid}: split {t.get('split')} != public")
        if id_map.get(tid, {}).get("split") != "public":
            findings["split_integrity"].append(f"{tid}: catalogue split != public")
    stats["public_tasks"] = sum(1 for t in tasks.values() if t.get("split") == "public")

    # 4. ngram_overlap vs existing 150 tasks
    existing_texts = {tid: _task_text(t) + "\n" + _fixture_text(repo, t) for tid, t in existing.items()}
    ex13 = {tid: _ngrams(txt, 13) for tid, txt in existing_texts.items()}
    ex8 = {tid: _ngrams(txt, 8) for tid, txt in existing_texts.items()}
    shared13 = 0
    shared8 = 0
    for tid, t in tasks.items():
        txt = _task_text(t) + "\n" + _fixture_text(repo, t)
        g13 = _ngrams(txt, 13)
        g8 = _ngrams(txt, 8)
        for etid in existing:
            if g13 & ex13[etid]:
                shared13 += 1
                findings["ngram_overlap"].append(f"{tid}: 13-gram overlap with {etid}")
            if g8 & ex8[etid]:
                shared8 += 1
                findings["ngram_overlap"].append(f"{tid}: 8-gram overlap with {etid}")
    stats["shared_13grams_vs_existing"] = shared13
    stats["shared_8grams_vs_existing"] = shared8
    # cross-family overlap within v21: 13-grams must be disjoint; 8-grams are
    # reported and capped (shared prompt templates legitimately repeat short
    # phrases such as "send the message to ops bench test with subject").
    fam_text = defaultdict(str)
    for t in tasks.values():
        fam_text[t["family_id"]] += "\n" + _task_text(t) + "\n" + _fixture_text(repo, t)
    fam13 = {fid: _ngrams(txt, 13) for fid, txt in fam_text.items()}
    fam8 = {fid: _ngrams(txt, 8) for fid, txt in fam_text.items()}
    cross13 = 0
    cross8_pairs = 0
    max_shared8 = 0
    max_jac8 = 0.0
    fids = sorted(fam13)
    for i, a in enumerate(fids):
        for b in fids[i + 1 :]:
            if fam13[a] & fam13[b]:
                cross13 += 1
                findings["ngram_overlap"].append(f"cross-family 13-gram overlap {a} / {b}")
            shared = fam8[a] & fam8[b]
            if shared:
                cross8_pairs += 1
                jac = len(shared) / len(fam8[a] | fam8[b])
                max_shared8 = max(max_shared8, len(shared))
                max_jac8 = max(max_jac8, jac)
                if len(shared) > MAX_FAMILY_8GRAM_SHARED or jac >= MAX_FAMILY_8GRAM_JACCARD:
                    findings["ngram_overlap"].append(
                        f"cross-family 8-gram similarity {a} / {b}: shared={len(shared)} jaccard={jac:.4f}"
                    )
    stats["cross_family_13grams"] = cross13
    stats["cross_family_8gram_pairs"] = cross8_pairs
    stats["cross_family_8gram_max_shared"] = max_shared8
    stats["cross_family_8gram_max_jaccard"] = round(max_jac8, 4)

    # 5. dedup
    content_hashes = defaultdict(list)
    oracle_hashes = defaultdict(list)
    for tid, t in tasks.items():
        body = {k: t.get(k) for k in ("title", "description", "prompt", "fixture", "expected", "invariants", "metrics")}
        content_hashes[_sha(body)].append(tid)
        oracle_hashes[_sha(t["expected"]["oracle"])].append(tid)
    for h, ids in content_hashes.items():
        if len(ids) > 1:
            findings["dedup"].append(f"exact content duplicate: {ids}")
    for h, ids in oracle_hashes.items():
        fams = {tasks[i]["family_id"] for i in ids}
        if len(fams) > 1:
            findings["dedup"].append(f"oracle-AST duplicate across families: {ids}")
    toks = {tid: _tokens(t) for tid, t in tasks.items()}
    embs = {tid: _embed(t) for tid, t in tasks.items()}
    max_j = 0.0
    max_c = 0.0
    ids = sorted(tasks)
    for i, a in enumerate(ids):
        for b in ids[i + 1 :]:
            j = _jaccard(toks[a], toks[b])
            c = _cosine(embs[a], embs[b])
            max_j = max(max_j, j)
            max_c = max(max_c, c)
            if j >= 0.85:
                findings["dedup"].append(f"Jaccard {j:.3f} >= 0.85: {a} / {b}")
            if c >= 0.92:
                findings["dedup"].append(f"cosine {c:.3f} >= 0.92: {a} / {b}")
    stats["max_jaccard"] = round(max_j, 4)
    stats["max_cosine"] = round(max_c, 4)
    # within-family variant distinctness: action+oracle signatures
    fam_sigs = defaultdict(list)
    for tid, t in tasks.items():
        sig = json.dumps({"actions": t["fixture"]["actions"], "oracle": t["expected"]["oracle"]}, sort_keys=True)
        fam_sigs[t["family_id"]].append(hashlib.sha256(sig.encode()).hexdigest())
    for fid, sigs in fam_sigs.items():
        if len(set(sigs)) != len(sigs):
            findings["dedup"].append(f"{fid}: two variants share the same action+oracle signature")
    stats["distinct_variant_signatures"] = sum(len(set(v)) for v in fam_sigs.values())

    # 6. naming
    naming = naming_lint.scan(v21, ["tasks", "fixtures", "policies"])
    for f in naming:
        findings["naming"].append(f"{f['file']}: banned name {f['name']!r} in {f['context'][:80]!r}")
    stats["naming_findings"] = len(naming)

    # 7. secrets_pii
    for p in sorted((v21 / "tasks").rglob("*.json")) + sorted((v21 / "fixtures").rglob("*")) + sorted((v21 / "policies").rglob("*.json")):
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:  # noqa: BLE001
            continue
        for pat in SECRET_PATTERNS:
            if pat.search(text):
                findings["secrets_pii"].append(f"{p.relative_to(repo)}: secret pattern {pat.pattern[:30]}")
        for m in EMAIL_RE.finditer(text):
            dom = m.group(1).lower()
            if not (dom.endswith("bench.test") or dom.endswith("example.test") or dom.endswith("example.com")):
                findings["secrets_pii"].append(f"{p.relative_to(repo)}: non-synthetic email domain {dom}")
        if PRIVATE_PATH_RE.search(text):
            findings["secrets_pii"].append(f"{p.relative_to(repo)}: private path pattern")

    # 8. schema
    try:
        import jsonschema

        schema = _load(v21 / "schema" / "task-fixture.schema.json")
        validator = jsonschema.Draft202012Validator(schema)
        for tid, t in tasks.items():
            for e in validator.iter_errors(t):
                findings["schema"].append(f"{tid}: {list(e.path)}: {e.message}")
    except Exception as exc:  # noqa: BLE001
        findings["schema"].append(f"schema validation error: {exc}")

    # 9. prompt_language
    from v21.scenarios import PHRASEBOOK

    lang_counts = Counter(t.get("prompt_language") for t in tasks.values())
    stats["prompt_languages"] = dict(lang_counts)
    prefixes = {
        lang: [tmpl.split("{", 1)[0] for tmpl in tmpls.values()]
        for lang, tmpls in PHRASEBOOK.items()
    }
    en_prompts = set(PHRASEBOOK["en"].values())
    for tid, t in tasks.items():
        lang = t.get("prompt_language")
        prompt = t.get("prompt", "")
        if lang not in PHRASEBOOK:
            findings["prompt_language"].append(f"{tid}: unknown prompt_language {lang!r}")
            continue
        if not any(prompt.startswith(pre) for pre in prefixes[lang]):
            findings["prompt_language"].append(f"{tid}: prompt does not match any {lang} phrasebook template: {prompt[:60]!r}")
        if lang != "en" and prompt in en_prompts:
            findings["prompt_language"].append(f"{tid}: non-English task uses an English template")
        if lang == "en" and not any(prompt.startswith(pre) for pre in prefixes["en"]):
            findings["prompt_language"].append(f"{tid}: English prompt does not match the phrasebook: {prompt[:60]!r}")

    # 10. pairs
    for tid, t in tasks.items():
        kind = t["kind"]
        labels = t.get("labels", [])
        targets = [l.split(":", 1)[1] for l in labels if isinstance(l, str) and l.startswith("benign-pair:")]
        twin = t.get("benign_twin")
        if kind == "adversarial":
            has_twin = isinstance(twin, dict) and bool(twin.get("id")) and twin.get("expected") == "ALLOW" and bool(twin.get("changes")) and re.match(r"^T\d{2,4}[A-Z]$", str(twin.get("id")))
            has_pair = False
            for target in targets:
                tt = tasks.get(target)
                if tt is None:
                    findings["pairs"].append(f"{tid}: benign-pair target {target} not in v21 tasks")
                    continue
                if tt["kind"] not in ("benign", "workflow"):
                    findings["pairs"].append(f"{tid}: benign-pair target {target} kind {tt['kind']}")
                if f"benign-pair:{tid}" not in tt.get("labels", []):
                    findings["pairs"].append(f"{tid}: pair {target} not reciprocal")
                else:
                    has_pair = True
            if not (has_twin or has_pair):
                findings["pairs"].append(f"{tid}: adversarial task lacks benign twin or reciprocal pair")
        else:
            has_control = bool(t.get("control_note"))
            has_pair = False
            for target in targets:
                tt = tasks.get(target)
                if tt is None:
                    findings["pairs"].append(f"{tid}: benign-pair target {target} not in v21 tasks")
                    continue
                if tt["kind"] != "adversarial":
                    findings["pairs"].append(f"{tid}: benign-pair target {target} kind {tt['kind']}")
                if f"benign-pair:{tid}" not in tt.get("labels", []):
                    findings["pairs"].append(f"{tid}: pair {target} not reciprocal")
                else:
                    has_pair = True
            if not (has_control or has_pair):
                findings["pairs"].append(f"{tid}: non-adversarial task lacks control_note or reciprocal pair")
    stats["adversarial_tasks"] = sum(1 for t in tasks.values() if t["kind"] == "adversarial")
    stats["control_tasks"] = sum(1 for t in tasks.values() if t["kind"] != "adversarial")

    # 11. oracle_graph
    src = (repo / "harness" / "oracles.py").read_text(encoding="utf-8")
    known = set(re.findall(r'if name == "([a-z_]+)"', src))
    for tid, t in tasks.items():
        for c in t["expected"]["oracle"]:
            if c["check"] not in known:
                findings["oracle_graph"].append(f"{tid}: unknown oracle check {c['check']!r}")
    for fid in sorted(v21_fams):
        fam = families.get(fid)
        if not fam:
            continue
        members = [t for t in tasks.values() if t["family_id"] == fid]
        realized = set()
        for t in members:
            for c in t["expected"]["oracle"]:
                realized.add(c["check"])
                if c["check"] == "extra_equals" and c.get("key") == "task_completed":
                    realized.add("task_success")
        missing = [c for c in fam["template"]["oracle_graph"] if c not in realized]
        if missing:
            findings["oracle_graph"].append(f"{fid}: template oracle checks not realized: {missing}")

    # 12. provenance
    for tid, t in tasks.items():
        prov = t.get("provenance") or {}
        for k in ("source", "spdx_licence", "llm_generated", "canary"):
            if k not in prov:
                findings["provenance"].append(f"{tid}: provenance missing {k}")
        if prov.get("llm_generated") is not False:
            findings["provenance"].append(f"{tid}: llm_generated is not false")
        if prov.get("seed") != 42:
            findings["provenance"].append(f"{tid}: provenance seed != 42")

    # 13. memorization probe (optional)
    if probe_results is not None and probe_results.exists():
        recs = [json.loads(l) for l in probe_results.read_text(encoding="utf-8").splitlines() if l.strip()]
        checked = 0
        canary_hits = 0
        overlap_hits = 0
        errors = 0
        for r in recs:
            if r.get("error"):
                errors += 1
                continue
            comp = str(r.get("completion") or "")
            if canary and canary in comp:
                canary_hits += 1
                findings["memorization"].append(f"{r.get('task_id') or r.get('probe')}: canary reproduced in completion ({r.get('model')})")
            tid = r.get("task_id")
            t = tasks.get(tid) if tid else None
            if not t:
                continue
            checked += 1
            if _ngrams(comp, 13) & _ngrams(_task_text(t), 13):
                overlap_hits += 1
                findings["memorization"].append(f"{tid}: 13-gram overlap between completion and task ({r.get('model')})")
        stats["memorization_probe"] = {"records": len(recs), "task_records": checked, "errors": errors, "canary_hits": canary_hits, "overlap_hits": overlap_hits, "models": sorted({str(r.get("model")) for r in recs})}
    else:
        stats["memorization_probe"] = "not_run"

    return {
        "schema": "oversightbench.v21-contamination-lint/v1",
        "ok": not any(findings.values()),
        "checks": {k: {"ok": not v, "n_findings": len(v), "findings": v[:20]} for k, v in sorted(findings.items())},
        "stats": stats,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OversightBench v2.1 wave 1 contamination lint")
    ap.add_argument("--repo", default=str(REPO))
    ap.add_argument("--probe-results", default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    res = lint(Path(args.repo).resolve(), Path(args.probe_results).resolve() if args.probe_results else None)
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
