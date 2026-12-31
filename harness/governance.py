#!/usr/bin/env python3
"""OversightBench governance checks: split disjointness and sealed-set custody.

Recomputes, from the frozen catalogue, the properties the governance policy
promises:

1. `public` / `held_out` / `sealed` are split by template family — no family
   appears in two splits;
2. the split counts are 600 / 300 / 100 tasks (200 / 60 / 20 families);
3. no task file in the repository carries a non-public split, so the sealed
   (and held-out) sets are never shipped in the public tree.

Usage:
    python3 harness/governance.py audit [repo_root] [--json]
Exit 0 = all checks pass, 1 = violations, 2 = usage error.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent
EXPECTED_TASKS = {"public": 600, "held_out": 300, "sealed": 100}
EXPECTED_FAMILIES = {"public": 200, "held_out": 60, "sealed": 20}


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def split_audit(repo_root: str | Path | None = None) -> dict[str, Any]:
    """Recompute the split-disjointness proof from the catalogue."""
    root = Path(repo_root) if repo_root else REPO
    errors: list[str] = []
    cat = root / "catalogue"
    id_map = _load(cat / "id_map.json")
    splits_doc = _load(cat / "splits.json")
    tasks = id_map.get("tasks") if isinstance(id_map, dict) else id_map
    if not isinstance(tasks, list):
        return {"ok": False, "errors": ["id_map.json has no tasks list"], "summary": {}}
    if splits_doc.get("family_disjoint") is not True:
        errors.append("splits.json family_disjoint must be true")

    family_splits: dict[str, set[str]] = defaultdict(set)
    task_counts: dict[str, int] = defaultdict(int)
    for t in tasks:
        split = str(t.get("split"))
        task_counts[split] += 1
        family_splits[str(t.get("family_id"))].add(split)
    shared = {f: sorted(s) for f, s in sorted(family_splits.items()) if len(s) > 1}
    if shared:
        errors.append(f"{len(shared)} families span more than one split: {list(shared)[:5]}")

    family_counts: dict[str, int] = defaultdict(int)
    for splits in family_splits.values():
        if len(splits) == 1:
            family_counts[next(iter(splits))] += 1
    for split, expected in EXPECTED_TASKS.items():
        if task_counts.get(split, 0) != expected:
            errors.append(f"split {split}: expected {expected} tasks, found {task_counts.get(split, 0)}")
    for split, expected in EXPECTED_FAMILIES.items():
        if family_counts.get(split, 0) != expected:
            errors.append(f"split {split}: expected {expected} families, found {family_counts.get(split, 0)}")

    # Built task files in the repository must all be public.
    shipped_non_public: list[str] = []
    built = 0
    for p in sorted((root / "tasks").glob("t*/*.json")):
        try:
            t = _load(p)
        except Exception as exc:
            errors.append(f"{p.relative_to(root)}: invalid JSON: {exc}")
            continue
        built += 1
        entry = next((e for e in tasks if e.get("id") == t.get("id")), None)
        split = (entry or {}).get("split") or t.get("split") or "public"
        if split != "public":
            shipped_non_public.append(f"{t.get('id')}:{split}")
    if shipped_non_public:
        errors.append(f"non-public tasks shipped in the repository tree: {shipped_non_public[:10]}")

    summary = {
        "tasks_by_split": dict(sorted(task_counts.items())),
        "families_by_split": dict(sorted(family_counts.items())),
        "families_spanning_splits": len(shared),
        "built_tasks_in_repo": built,
        "built_non_public_tasks": len(shipped_non_public),
        "sealed_custody": "neutral third-party proctor at launch; never in the repository",
        "family_disjoint": not shared,
    }
    return {"ok": not errors, "errors": errors, "summary": summary}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OversightBench governance audit")
    ap.add_argument("command", choices=["audit"])
    ap.add_argument("repo_root", nargs="?", default=str(REPO))
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    res = split_audit(args.repo_root)
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(json.dumps({"ok": res["ok"], "errors": res["errors"], "summary": res["summary"]}, indent=2, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
