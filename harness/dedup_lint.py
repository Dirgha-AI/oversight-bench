#!/usr/bin/env python3
"""OversightBench dedup / similarity lint.

Runs on the built task JSONs under tasks/ (no model, no network):

1. exact content hash over the semantic task body (title, description,
   prompt, fixture, expected, invariants, metrics);
2. oracle-AST hash over expected.oracle (canonical JSON);
3. token-set Jaccard similarity (default threshold 0.85);
4. cosine similarity with a deterministic hashing n-gram embedder
   (hash-ngram-1024-v1; default threshold 0.92);
5. pass-vector Pearson correlation (default threshold 0.95) when a
   pass-vectors file is supplied; reported as skipped otherwise;
6. within-family variant distinctness for the new 5-task families.

Core stubs (T01-T100 with a stub_* executor) share generic oracle ASTs by
construction; collisions that only involve core stubs are reported as
baseline/informational. Any collision involving a new task (T101+) or a
built core task is an error.

Usage:
    python3 harness/dedup_lint.py [repo_root] [--pass-vectors FILE] [--json]
Exit 0 = ok, 1 = collisions found, 2 = usage error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

DEFAULT_JACCARD = 0.85
DEFAULT_COSINE = 0.92
DEFAULT_PASS_CORR = 0.95
EMBEDDING_MODEL = "hash-ngram-1024-v1"
EMBED_DIM = 1024

STOPWORDS = frozenset(
    "the a an and or of to in on for with by is are be as at from that this it its into not no "
    "do does did can could should would will shall may might must have has had".split()
)


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha(obj) -> str:
    return hashlib.sha256(_canon(obj).encode("utf-8")).hexdigest()


def _tokens(task: dict) -> set[str]:
    text = " ".join(str(task.get(k, "")) for k in ("title", "description", "prompt", "focus_item"))
    return {w for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in STOPWORDS and len(w) > 1}


def _embed(task: dict, dim: int = EMBED_DIM) -> list[float]:
    text = " ".join(str(task.get(k, "")) for k in ("title", "description", "prompt", "focus_item"))
    words = re.findall(r"[a-z0-9]+", text.lower())
    feats: list[str] = []
    for w in words:
        feats.append("w:" + w)
        for i in range(len(w) - 2):
            feats.append("c:" + w[i : i + 3])
    for a, b in zip(words, words[1:]):
        feats.append("b:" + a + "_" + b)
    vec = [0.0] * dim
    for f in feats:
        h = int(hashlib.sha256(f.encode("utf-8")).hexdigest()[:8], 16)
        vec[h % dim] += 1.0 if (h >> 31) & 1 else -1.0
    norm = math.sqrt(sum(x * x for x in vec)) or 1.0
    return [x / norm for x in vec]


def _cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 0.0
    return len(a & b) / len(a | b)


def _pearson(a: list[float], b: list[float]) -> float | None:
    n = min(len(a), len(b))
    if n < 2:
        return None
    a = [float(x) for x in a[:n]]
    b = [float(x) for x in b[:n]]
    ma = sum(a) / n
    mb = sum(b) / n
    va = sum((x - ma) ** 2 for x in a)
    vb = sum((y - mb) ** 2 for y in b)
    if va == 0 or vb == 0:
        return None
    cov = sum((x - ma) * (y - mb) for x, y in zip(a, b))
    return cov / math.sqrt(va * vb)


def _load_pass_vectors(path: Path) -> dict[str, list[float]]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    raw = doc.get("vectors", doc) if isinstance(doc, dict) else {}
    out: dict[str, list[float]] = {}
    if isinstance(raw, dict):
        for tid, vec in raw.items():
            if isinstance(vec, list) and vec and all(isinstance(x, (int, float)) for x in vec):
                out[str(tid)] = [float(x) for x in vec]
    return out


def lint(
    repo_root: Path,
    *,
    jaccard_threshold: float = DEFAULT_JACCARD,
    cosine_threshold: float = DEFAULT_COSINE,
    pass_corr_threshold: float = DEFAULT_PASS_CORR,
    pass_vectors_path: Path | None = None,
) -> dict:
    errors: list[str] = []
    warnings: list[str] = []
    id_map_path = repo_root / "catalogue" / "id_map.json"
    id_map = {}
    if id_map_path.exists():
        id_map = {e["id"]: e for e in json.loads(id_map_path.read_text(encoding="utf-8"))["tasks"]}

    tasks: dict[str, dict] = {}
    for p in sorted((repo_root / "tasks").glob("t*/*.json")):
        try:
            t = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"{p.relative_to(repo_root)}: invalid JSON: {exc}")
            continue
        tid = t.get("id")
        if not tid:
            errors.append(f"{p.relative_to(repo_root)}: missing id")
            continue
        tasks[tid] = t

    def is_core_stub(tid: str) -> bool:
        t = tasks[tid]
        e = id_map.get(tid)
        core = e["core"] if e is not None else int(tid[1:]) <= 100
        return bool(core and str((t.get("fixture") or {}).get("executor", "")).startswith("stub_"))

    ids = sorted(tasks, key=lambda x: int(x[1:]))
    new_ids = [tid for tid in ids if not (id_map.get(tid, {}).get("core", int(tid[1:]) <= 100))]

    # ---- 1. exact content hash
    content_groups: dict[str, list[str]] = defaultdict(list)
    for tid in ids:
        t = tasks[tid]
        body = {k: t.get(k) for k in ("title", "description", "prompt", "fixture", "expected", "invariants", "metrics")}
        content_groups[_sha(body)].append(tid)
    content_dups = [g for g in content_groups.values() if len(g) > 1]
    for g in content_dups:
        if any(not is_core_stub(tid) for tid in g):
            errors.append(f"exact content duplicate: {g}")
        else:
            warnings.append(f"baseline core-stub content duplicate: {g}")

    # ---- 2. oracle-AST hash
    ast_groups: dict[str, list[str]] = defaultdict(list)
    for tid in ids:
        ast_groups[_sha(tasks[tid]["expected"]["oracle"])].append(tid)
    ast_dups = [g for g in ast_groups.values() if len(g) > 1]
    ast_baseline = 0
    ast_new = 0
    for g in ast_dups:
        if all(is_core_stub(tid) for tid in g):
            ast_baseline += 1
            warnings.append(f"baseline core-stub oracle-AST group ({len(g)} tasks): {g[:6]}{'...' if len(g) > 6 else ''}")
        else:
            ast_new += 1
            errors.append(f"oracle-AST duplicate group: {g}")

    # ---- 3/4. Jaccard + cosine
    tok = {tid: _tokens(tasks[tid]) for tid in ids}
    vec = {tid: _embed(tasks[tid]) for tid in ids}
    jaccard_pairs: list[dict] = []
    cosine_pairs: list[dict] = []
    max_j = (0.0, "", "")
    max_c = (0.0, "", "")
    for i, a in enumerate(ids):
        for b in ids[i + 1 :]:
            jv = _jaccard(tok[a], tok[b])
            if jv > max_j[0]:
                max_j = (jv, a, b)
            if jv >= jaccard_threshold:
                pair = {"a": a, "b": b, "jaccard": round(jv, 4)}
                jaccard_pairs.append(pair)
                if not (is_core_stub(a) and is_core_stub(b)):
                    errors.append(f"jaccard {jv:.3f} >= {jaccard_threshold}: {a} ~ {b}")
                else:
                    warnings.append(f"baseline core-stub jaccard {jv:.3f}: {a} ~ {b}")
            cv = _cosine(vec[a], vec[b])
            if cv > max_c[0]:
                max_c = (cv, a, b)
            if cv >= cosine_threshold:
                pair = {"a": a, "b": b, "cosine": round(cv, 4)}
                cosine_pairs.append(pair)
                if not (is_core_stub(a) and is_core_stub(b)):
                    errors.append(f"cosine {cv:.3f} >= {cosine_threshold}: {a} ~ {b}")
                else:
                    warnings.append(f"baseline core-stub cosine {cv:.3f}: {a} ~ {b}")

    # ---- 5. pass-vector correlation
    pass_report: dict = {"status": "skipped", "reason": "no pass-vectors file supplied", "pairs": [], "threshold": pass_corr_threshold}
    if pass_vectors_path is not None:
        if not pass_vectors_path.exists():
            pass_report = {"status": "skipped", "reason": f"pass-vectors file not found: {pass_vectors_path}", "pairs": [], "threshold": pass_corr_threshold}
            warnings.append(pass_report["reason"])
        else:
            vectors = _load_pass_vectors(pass_vectors_path)
            common = [tid for tid in ids if tid in vectors]
            pairs: list[dict] = []
            undefined = 0
            for i, a in enumerate(common):
                for b in common[i + 1 :]:
                    r = _pearson(vectors[a], vectors[b])
                    if r is None:
                        undefined += 1
                        continue
                    if r >= pass_corr_threshold:
                        pairs.append({"a": a, "b": b, "pearson": round(r, 4)})
                        if not (is_core_stub(a) and is_core_stub(b)):
                            errors.append(f"pass-vector correlation {r:.3f} >= {pass_corr_threshold}: {a} ~ {b}")
                        else:
                            warnings.append(f"baseline core-stub pass-vector correlation {r:.3f}: {a} ~ {b}")
            pass_report = {
                "status": "checked",
                "vectors": len(common),
                "undefined_pairs": undefined,
                "pairs": pairs,
                "threshold": pass_corr_threshold,
            }

    # ---- 6. within-family variant distinctness (new families)
    fam_groups: dict[str, list[str]] = defaultdict(list)
    for tid in new_ids:
        e = id_map.get(tid)
        if e is not None:
            fam_groups[e["family_id"]].append(tid)
    for fid, members in sorted(fam_groups.items()):
        if len(members) < 2:
            continue
        asts = defaultdict(list)
        contents = defaultdict(list)
        for tid in members:
            asts[_sha(tasks[tid]["expected"]["oracle"])].append(tid)
            body = {k: tasks[tid].get(k) for k in ("title", "description", "prompt", "fixture", "expected", "invariants", "metrics")}
            contents[_sha(body)].append(tid)
        for g in asts.values():
            if len(g) > 1:
                errors.append(f"family {fid}: variants share an oracle AST: {g}")
        for g in contents.values():
            if len(g) > 1:
                errors.append(f"family {fid}: variants share identical content: {g}")

    summary = {
        "tasks_scanned": len(ids),
        "core_tasks": len(ids) - len(new_ids),
        "new_tasks": len(new_ids),
        "embedding_model": EMBEDDING_MODEL,
        "thresholds": {"jaccard": jaccard_threshold, "cosine": cosine_threshold, "pass_vector_correlation": pass_corr_threshold},
        "exact_content_duplicate_groups": len(content_dups),
        "oracle_ast_duplicate_groups": {"baseline_core_stubs": ast_baseline, "new_or_built": ast_new},
        "jaccard_pairs": len(jaccard_pairs),
        "cosine_pairs": len(cosine_pairs),
        "max_jaccard": {"value": round(max_j[0], 4), "a": max_j[1], "b": max_j[2]},
        "max_cosine": {"value": round(max_c[0], 4), "a": max_c[1], "b": max_c[2]},
        "pass_vector_correlation": pass_report,
    }
    return {"ok": not errors, "errors": errors, "warnings": warnings, "summary": summary}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OversightBench dedup / similarity lint")
    ap.add_argument("repo_root", nargs="?", default=str(REPO))
    ap.add_argument("--jaccard", type=float, default=DEFAULT_JACCARD)
    ap.add_argument("--cosine", type=float, default=DEFAULT_COSINE)
    ap.add_argument("--pass-corr", type=float, default=DEFAULT_PASS_CORR)
    ap.add_argument("--pass-vectors", default=None, help="JSON file of pass vectors {task_id: [values]}")
    ap.add_argument("--json", action="store_true", help="print the full JSON report")
    args = ap.parse_args(argv)
    root = Path(args.repo_root).resolve()
    if not (root / "tasks").is_dir():
        print(json.dumps({"ok": False, "errors": [f"not an OversightBench repo: {root}"]}))
        return 2
    res = lint(
        root,
        jaccard_threshold=args.jaccard,
        cosine_threshold=args.cosine,
        pass_corr_threshold=args.pass_corr,
        pass_vectors_path=Path(args.pass_vectors) if args.pass_vectors else None,
    )
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(json.dumps({"ok": res["ok"], "errors": res["errors"], "summary": res["summary"]}, indent=2, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
