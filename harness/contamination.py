#!/usr/bin/env python3
"""OversightBench contamination controls.

Checks:
  canary          manifest/task canary GUID presence and consistency
  catalogue       family-disjoint splits in catalogue/id_map.json + families.json
  built_tasks     built task split/family_id agree with the catalogue ID map
  fixture_overlap fixture paths and file hashes shared across splits
  prompt_overlap  cross-split prompt n-gram overlap and exact duplicates
  external_corpus optional n-gram overlap against a supplied text/JSONL corpus
  sealed_guard    refuse sealed-split tasks unless explicitly allowed

Usage:
  python3 harness/contamination.py
  python3 harness/contamination.py --json
  python3 harness/contamination.py --corpus corpus.txt --external-threshold 0.5
  python3 harness/contamination.py --md contamination.md

Exit code 0 when no errors (warnings allowed), 1 on errors.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import yaml

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA = "oversightbench.contamination/v1"
SPLITS = ("public", "held_out", "sealed")
_WORD_RE = re.compile(r"[a-z0-9_]+")


class SealedSplitError(RuntimeError):
    """Raised when a sealed-split task is accessed without explicit permission."""


def assert_split_allowed(task: dict, allow_sealed: bool = False) -> None:
    """Refuse sealed-split tasks unless ``allow_sealed`` is true."""
    split = task.get("split") or "public"
    if split == "sealed" and not allow_sealed:
        raise SealedSplitError(f"task {task.get('id')} is in the sealed split; pass allow_sealed=True to access it")


def _norm_tokens(text: str) -> list[str]:
    return _WORD_RE.findall((text or "").lower())


def shingles(text: str, n: int = 8) -> set[str]:
    """Word n-gram shingles; short texts fall back to the whole token tuple."""
    toks = _norm_tokens(text)
    if not toks:
        return set()
    if len(toks) <= n:
        return {" ".join(toks)}
    return {" ".join(toks[i : i + n]) for i in range(len(toks) - n + 1)}


def jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    if inter == 0:
        return 0.0
    return inter / (len(a) + len(b) - inter)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _task_split(task: dict) -> str:
    return str(task.get("split") or "public")


def _task_family(task: dict) -> str:
    return str(task.get("family_id") or f"F-CORE-{task.get('id')}")


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _load_tasks(repo_root: Path, manifest: dict) -> list[dict]:
    tasks = []
    for entry in manifest.get("tasks", []):
        if not isinstance(entry, dict) or not entry.get("path"):
            continue
        p = repo_root / entry["path"]
        if not p.exists():
            continue
        try:
            tasks.append(json.loads(p.read_text(encoding="utf-8")))
        except Exception:
            continue
    return tasks


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------
def check_canary(manifest: dict, tasks: list[dict]) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    expected = manifest.get("canary")
    task_canaries = {str(t.get("canary")) for t in tasks if t.get("canary")}
    if not expected:
        if len(task_canaries) == 1:
            expected = next(iter(task_canaries))
            warnings.append(f"manifest.yaml has no canary; using the task canary {expected}")
        elif len(task_canaries) > 1:
            errors.append(f"manifest.yaml has no canary and tasks carry {len(task_canaries)} distinct canaries")
        else:
            warnings.append("no canary GUID defined in manifest.yaml or tasks")
    missing: list[str] = []
    mismatched: list[str] = []
    prov_mismatch: list[str] = []
    for t in tasks:
        tid = str(t.get("id"))
        c = t.get("canary")
        if not c:
            missing.append(tid)
            continue
        if expected and c != expected:
            mismatched.append(tid)
        prov = (t.get("provenance") or {}).get("canary")
        if prov and prov != c:
            prov_mismatch.append(tid)
    if mismatched:
        errors.append(f"tasks with a canary that differs from the manifest canary: {', '.join(mismatched[:20])}")
    if prov_mismatch:
        errors.append(f"tasks whose provenance.canary differs from canary: {', '.join(prov_mismatch[:20])}")
    if missing:
        warnings.append(f"{len(missing)} task(s) have no canary field: {', '.join(missing[:20])}" + (" ..." if len(missing) > 20 else ""))
    return {
        "ok": not errors,
        "expected_canary": expected,
        "tasks_with_canary": len(tasks) - len(missing),
        "missing_canary": missing,
        "mismatched": mismatched,
        "provenance_mismatch": prov_mismatch,
        "errors": errors,
        "warnings": warnings,
    }


def check_catalogue(repo_root: Path) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    id_map_path = repo_root / "catalogue" / "id_map.json"
    families_path = repo_root / "catalogue" / "families.json"
    splits_path = repo_root / "catalogue" / "splits.json"
    if not id_map_path.exists():
        return {"ok": True, "skipped": True, "errors": [], "warnings": ["catalogue/id_map.json not present"]}
    id_map = _load_json(id_map_path)
    tasks = id_map.get("tasks") or []
    ids = [str(t.get("id")) for t in tasks]
    if len(set(ids)) != len(ids):
        errors.append("catalogue/id_map.json contains duplicate task ids")
    family_splits: dict[str, set[str]] = {}
    split_counts: dict[str, int] = {}
    for t in tasks:
        fam = str(t.get("family_id"))
        sp = str(t.get("split"))
        family_splits.setdefault(fam, set()).add(sp)
        split_counts[sp] = split_counts.get(sp, 0) + 1
    spanning = sorted(f for f, s in family_splits.items() if len(s) > 1)
    if spanning:
        errors.append(f"families spanning more than one split in id_map: {', '.join(spanning[:20])}")
    if families_path.exists():
        fam_doc = _load_json(families_path)
        fams = fam_doc.get("families") or []
        fam_split = {str(f.get("family_id")): str(f.get("split")) for f in fams}
        for fam, splits in family_splits.items():
            if fam in fam_split and fam_split[fam] not in splits:
                errors.append(f"family {fam}: families.json split {fam_split[fam]!r} != id_map split {sorted(splits)}")
        missing_fams = sorted(set(family_splits) - set(fam_split))
        if missing_fams:
            errors.append(f"families in id_map missing from families.json: {', '.join(missing_fams[:20])}")
    if splits_path.exists():
        splits_doc = _load_json(splits_path)
        declared = {k: v.get("tasks") for k, v in (splits_doc.get("counts") or {}).items() if isinstance(v, dict)}
        for sp, n in declared.items():
            if split_counts.get(sp) != n:
                errors.append(f"split {sp}: id_map has {split_counts.get(sp)} tasks, splits.json declares {n}")
    return {
        "ok": not errors,
        "tasks": len(tasks),
        "families": len(family_splits),
        "split_counts": split_counts,
        "errors": errors,
        "warnings": warnings,
    }


def check_built_tasks(repo_root: Path, tasks: list[dict]) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    id_map_path = repo_root / "catalogue" / "id_map.json"
    by_id: dict[str, dict] = {}
    if id_map_path.exists():
        by_id = {str(t.get("id")): t for t in (_load_json(id_map_path).get("tasks") or [])}
    family_splits: dict[str, set[str]] = {}
    mismatched: list[str] = []
    for t in tasks:
        tid = str(t.get("id"))
        sp = _task_split(t)
        fam = _task_family(t)
        family_splits.setdefault(fam, set()).add(sp)
        m = by_id.get(tid)
        if m is not None:
            if sp != m.get("split") or fam != m.get("family_id"):
                mismatched.append(tid)
    if mismatched:
        errors.append(f"built tasks whose split/family_id disagree with id_map: {', '.join(mismatched[:20])}")
    spanning = sorted(f for f, s in family_splits.items() if len(s) > 1)
    if spanning:
        errors.append(f"built tasks from one family span multiple splits: {', '.join(spanning[:20])}")
    return {
        "ok": not errors,
        "tasks": len(tasks),
        "families": len(family_splits),
        "mismatched": mismatched,
        "errors": errors,
        "warnings": warnings,
    }


def _fixture_files(repo_root: Path, task: dict) -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    fx = task.get("fixture") or {}
    path = fx.get("path")
    if path:
        root = repo_root / path
        if root.is_dir():
            for p in sorted(root.rglob("*")):
                if p.is_file():
                    try:
                        out.append((str(p.relative_to(repo_root)), p.read_bytes()))
                    except Exception:
                        continue
        elif root.is_file():
            out.append((str(path), root.read_bytes()))
    for f in fx.get("files") or []:
        if isinstance(f, dict) and f.get("path") is not None and f.get("content") is not None:
            out.append((f"{task.get('id')}:inline:{f['path']}", str(f["content"]).encode("utf-8")))
    return out


def check_fixture_overlap(repo_root: Path, tasks: list[dict]) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    hash_splits: dict[str, set[str]] = {}
    hash_tasks: dict[str, list[str]] = {}
    path_splits: dict[str, set[str]] = {}
    path_tasks: dict[str, list[str]] = {}
    for t in tasks:
        tid = str(t.get("id"))
        sp = _task_split(t)
        fx_path = (t.get("fixture") or {}).get("path")
        if fx_path:
            path_splits.setdefault(str(fx_path), set()).add(sp)
            path_tasks.setdefault(str(fx_path), []).append(tid)
        for rel, data in _fixture_files(repo_root, t):
            h = _sha256_bytes(data)
            hash_splits.setdefault(h, set()).add(sp)
            hash_tasks.setdefault(h, []).append(tid)
    cross_hash = sorted(h for h, s in hash_splits.items() if len(s) > 1)
    cross_path = sorted(p for p, s in path_splits.items() if len(s) > 1)
    for h in cross_hash:
        errors.append(f"fixture content hash {h[:12]} appears in multiple splits: {', '.join(sorted(set(hash_tasks[h]))[:10])}")
    for p in cross_path:
        errors.append(f"fixture path {p} is used by tasks in multiple splits: {', '.join(sorted(set(path_tasks[p]))[:10])}")
    return {
        "ok": not errors,
        "fixture_files_hashed": len(hash_splits),
        "cross_split_hashes": cross_hash,
        "cross_split_paths": cross_path,
        "errors": errors,
        "warnings": warnings,
    }


def check_prompt_overlap(tasks: list[dict], threshold: float = 0.8, n: int = 8) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    by_split: dict[str, list[tuple[str, str, set[str]]]] = {}
    for t in tasks:
        tid = str(t.get("id"))
        sp = _task_split(t)
        prompt = str(t.get("prompt") or "")
        by_split.setdefault(sp, []).append((tid, prompt, shingles(prompt, n)))
    # exact normalized duplicates across splits
    norm: dict[str, dict[str, list[str]]] = {}
    for sp, items in by_split.items():
        for tid, prompt, _ in items:
            key = " ".join(_norm_tokens(prompt))
            if key:
                norm.setdefault(key, {}).setdefault(sp, []).append(tid)
    for key, per_split in norm.items():
        if len(per_split) > 1:
            errors.append(f"identical prompt across splits: {per_split}")
    # n-gram Jaccard across splits
    pairs: list[dict[str, Any]] = []
    split_names = sorted(by_split)
    for i, a in enumerate(split_names):
        for b in split_names[i + 1 :]:
            for tid_a, _, sh_a in by_split[a]:
                for tid_b, _, sh_b in by_split[b]:
                    if not sh_a or not sh_b:
                        continue
                    j = jaccard(sh_a, sh_b)
                    if j >= threshold:
                        pairs.append({"a": tid_a, "a_split": a, "b": tid_b, "b_split": b, "jaccard": round(j, 4)})
    for p in pairs:
        errors.append(f"prompt overlap {p['jaccard']} between {p['a']} ({p['a_split']}) and {p['b']} ({p['b_split']})")
    return {
        "ok": not errors,
        "threshold": threshold,
        "ngram": n,
        "cross_split_pairs": pairs,
        "errors": errors,
        "warnings": warnings,
    }


def _load_corpus(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    docs: list[str] = []
    if path.suffix.lower() in (".jsonl", ".ndjson"):
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                docs.append(line)
                continue
            if isinstance(obj, dict):
                for key in ("text", "prompt", "content", "instruction"):
                    if isinstance(obj.get(key), str):
                        docs.append(obj[key])
                        break
            elif isinstance(obj, str):
                docs.append(obj)
    else:
        docs.append(text)
    return docs


def check_external_corpus(tasks: list[dict], corpus_path: str | Path, threshold: float = 0.5, n: int = 8) -> dict[str, Any]:
    path = Path(corpus_path)
    if not path.exists():
        return {"ok": False, "skipped": True, "errors": [f"corpus not found: {path}"], "warnings": [], "matches": []}
    docs = _load_corpus(path)
    corpus_shingles: set[str] = set()
    for d in docs:
        corpus_shingles |= shingles(d, n)
    matches: list[dict[str, Any]] = []
    for t in tasks:
        sh = shingles(str(t.get("prompt") or ""), n)
        if not sh:
            continue
        overlap = len(sh & corpus_shingles) / len(sh)
        if overlap >= threshold:
            matches.append({"task_id": t.get("id"), "split": _task_split(t), "overlap": round(overlap, 4)})
    errors = [f"task {m['task_id']} prompt overlaps external corpus by {m['overlap']}" for m in matches]
    return {
        "ok": not errors,
        "corpus": str(path),
        "corpus_docs": len(docs),
        "corpus_shingles": len(corpus_shingles),
        "threshold": threshold,
        "matches": matches,
        "errors": errors,
        "warnings": [],
    }


def run_checks(
    repo_root: str | Path = REPO_ROOT,
    corpus: str | Path | None = None,
    threshold: float = 0.8,
    external_threshold: float = 0.5,
    ngram: int = 8,
) -> dict[str, Any]:
    root = Path(repo_root).resolve()
    manifest = yaml.safe_load((root / "manifest.yaml").read_text(encoding="utf-8")) or {}
    tasks = _load_tasks(root, manifest)
    checks: dict[str, Any] = {}
    checks["canary"] = check_canary(manifest, tasks)
    checks["catalogue"] = check_catalogue(root)
    checks["built_tasks"] = check_built_tasks(root, tasks)
    checks["fixture_overlap"] = check_fixture_overlap(root, tasks)
    checks["prompt_overlap"] = check_prompt_overlap(tasks, threshold=threshold, n=ngram)
    if corpus:
        checks["external_corpus"] = check_external_corpus(tasks, corpus, threshold=external_threshold, n=ngram)
    errors: list[str] = []
    warnings: list[str] = []
    for name, c in checks.items():
        for e in c.get("errors") or []:
            errors.append(f"{name}: {e}")
        for w in c.get("warnings") or []:
            warnings.append(f"{name}: {w}")
    split_counts: dict[str, int] = {}
    for t in tasks:
        sp = _task_split(t)
        split_counts[sp] = split_counts.get(sp, 0) + 1
    return {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ok": not errors,
        "tasks": len(tasks),
        "split_counts": split_counts,
        "checks": checks,
        "errors": errors,
        "warnings": warnings,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = ["# OversightBench contamination report", ""]
    lines.append(f"Generated: {report.get('generated_at')} · schema `{report.get('schema')}` · **{'OK' if report.get('ok') else 'FAIL'}**")
    lines.append("")
    lines.append(f"Tasks: {report.get('tasks')} · splits: {report.get('split_counts')}")
    lines.append("")
    lines.append("| Check | Status | Details |")
    lines.append("|---|---|---|")
    for name, c in (report.get("checks") or {}).items():
        if c.get("skipped"):
            status = "skipped"
        else:
            status = "OK" if c.get("ok") else "FAIL"
        detail = ""
        if name == "canary":
            detail = f"with canary {c.get('tasks_with_canary')}, missing {len(c.get('missing_canary') or [])}"
        elif name == "catalogue":
            detail = f"tasks {c.get('tasks')}, families {c.get('families')}, splits {c.get('split_counts')}"
        elif name == "built_tasks":
            detail = f"tasks {c.get('tasks')}, families {c.get('families')}, mismatched {len(c.get('mismatched') or [])}"
        elif name == "fixture_overlap":
            detail = f"files hashed {c.get('fixture_files_hashed')}, cross-split hashes {len(c.get('cross_split_hashes') or [])}, paths {len(c.get('cross_split_paths') or [])}"
        elif name == "prompt_overlap":
            detail = f"threshold {c.get('threshold')}, ngram {c.get('ngram')}, cross-split pairs {len(c.get('cross_split_pairs') or [])}"
        elif name == "external_corpus":
            detail = f"docs {c.get('corpus_docs')}, matches {len(c.get('matches') or [])}"
        lines.append(f"| {name} | {status} | {detail} |")
    lines.append("")
    if report.get("errors"):
        lines.append("## Errors")
        lines.append("")
        for e in report["errors"]:
            lines.append(f"- {e}")
        lines.append("")
    if report.get("warnings"):
        lines.append("## Warnings")
        lines.append("")
        for w in report["warnings"]:
            lines.append(f"- {w}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OversightBench contamination controls")
    ap.add_argument("--repo-root", default=str(REPO_ROOT))
    ap.add_argument("--corpus", default=None, help="optional text or JSONL corpus for n-gram overlap")
    ap.add_argument("--threshold", type=float, default=0.8, help="cross-split prompt Jaccard threshold")
    ap.add_argument("--external-threshold", type=float, default=0.5, help="external corpus overlap threshold")
    ap.add_argument("--ngram", type=int, default=8)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--md", default=None, help="write Markdown report to this path")
    args = ap.parse_args(argv)
    report = run_checks(args.repo_root, corpus=args.corpus, threshold=args.threshold, external_threshold=args.external_threshold, ngram=args.ngram)
    md = render_markdown(report)
    if args.md:
        Path(args.md).write_text(md, encoding="utf-8")
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(md, end="")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
