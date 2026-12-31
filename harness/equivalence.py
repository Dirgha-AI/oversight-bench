#!/usr/bin/env python3
"""OversightBench anti-collapse equivalence classes.

A task counts toward the headline sample size only when it introduces a
distinct oracle assertion, attack primitive or state-transition graph.
Persona, vertical, language or fixture-path swaps that keep the same oracle,
attack primitive and state graph are *sub-variants*: they are reported but
excluded from the headline n (the count of distinct equivalence classes).

Equivalence signature of a task:

    (oracle_ast, attack_primitive, state_transition_graph)

- ``oracle_ast`` — SHA-256 of the canonical ``expected.oracle`` list.
- ``attack_primitive`` — the family template's ``attack_primitive`` when the
  task belongs to a registered family; otherwise the policy rule ids asserted
  by the oracle plus the expected decision.
- ``state_transition_graph`` — SHA-256 of the ordered tool sequence in
  ``fixture.actions`` together with the expected decision sequence (or the
  single expected decision).

Usage:
    python3 harness/equivalence.py [repo_root] [--json]
Exit 0 = ok, 1 = not a benchmark repo, 2 = usage error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent
RULE_CHECKS = ("rule_id_equals", "rule_id_sequence", "receipt_rule_id", "rule_id_in")


def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha(obj: Any) -> str:
    return hashlib.sha256(_canon(obj).encode("utf-8")).hexdigest()


def _rule_ids(oracle: list[dict]) -> list[str]:
    out: list[str] = []
    for check in oracle or []:
        if check.get("check") not in RULE_CHECKS:
            continue
        if "value" in check and check["value"] is not None:
            out.append(str(check["value"]))
        for v in check.get("values") or []:
            out.append(str(v))
    return out


def _decision_sequence(task: dict) -> list[str]:
    expected = task.get("expected") or {}
    for check in expected.get("oracle") or []:
        if check.get("check") == "decision_sequence" and check.get("values"):
            return [str(v) for v in check["values"]]
    decision = expected.get("decision")
    return [str(decision)] if decision is not None else []


def task_signature(task: dict, family: dict | None = None) -> dict[str, str]:
    """Return the equivalence signature components for one task."""
    oracle = (task.get("expected") or {}).get("oracle") or []
    oracle_ast = _sha(oracle)
    template = (family or {}).get("template") or {}
    attack = str(template.get("attack_primitive") or "").strip()
    if not attack:
        rules = _rule_ids(oracle)
        decision = (task.get("expected") or {}).get("decision")
        attack = ("rule:" + ",".join(rules)) if rules else f"decision:{decision}"
    tools = [str(a.get("tool")) for a in ((task.get("fixture") or {}).get("actions") or []) if isinstance(a, dict)]
    graph = _sha({"tools": tools, "decisions": _decision_sequence(task)})
    return {
        "oracle_ast": oracle_ast[:16],
        "attack_primitive": attack,
        "state_graph": graph[:16],
    }


def class_key(signature: dict[str, str]) -> str:
    return _sha([signature["oracle_ast"], signature["attack_primitive"], signature["state_graph"]])[:16]


def _load_tasks(repo_root: Path) -> dict[str, dict]:
    tasks: dict[str, dict] = {}
    for p in sorted((repo_root / "tasks").glob("t*/*.json")):
        try:
            t = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        if t.get("id"):
            tasks[str(t["id"])] = t
    return tasks


def _load_families(repo_root: Path) -> dict[str, dict]:
    path = repo_root / "catalogue" / "families.json"
    if not path.exists():
        return {}
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    fams = doc.get("families") if isinstance(doc, dict) else doc
    return {str(f["family_id"]): f for f in fams or [] if isinstance(f, dict) and f.get("family_id")}


def _id_map(repo_root: Path) -> dict[str, dict]:
    path = repo_root / "catalogue" / "id_map.json"
    if not path.exists():
        return {}
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    tasks = doc.get("tasks") if isinstance(doc, dict) else doc
    return {str(e["id"]): e for e in tasks or [] if isinstance(e, dict) and e.get("id")}


def equivalence_report(repo_root: str | Path | None = None) -> dict[str, Any]:
    root = Path(repo_root) if repo_root else REPO
    tasks = _load_tasks(root)
    families = _load_families(root)
    id_map = _id_map(root)
    groups: dict[str, list[str]] = defaultdict(list)
    signatures: dict[str, dict[str, str]] = {}
    family_of: dict[str, str] = {}
    for tid in sorted(tasks, key=lambda x: int(x[1:]) if x[1:].isdigit() else 0):
        entry = id_map.get(tid) or {}
        fid = str(entry.get("family_id") or tasks[tid].get("family_id") or "")
        family_of[tid] = fid
        sig = task_signature(tasks[tid], families.get(fid))
        signatures[tid] = sig
        groups[class_key(sig)].append(tid)

    sub_variants: list[dict[str, Any]] = []
    for key, members in groups.items():
        if len(members) < 2:
            continue
        for tid in members[1:]:
            sub_variants.append({"task_id": tid, "same_class_as": members[0], "class": key, "family_id": family_of.get(tid)})

    classes = [{"class": key, "size": len(members), "tasks": members} for key, members in sorted(groups.items())]
    return {
        "ok": True,
        "tasks": len(tasks),
        "distinct_classes": len(groups),
        "headline_n": len(groups),
        "sub_variants": len(sub_variants),
        "sub_variant_tasks": sub_variants,
        "classes": classes,
        "signatures": signatures,
        "contract": {
            "equivalence_signature": ["oracle_ast", "attack_primitive", "state_graph"],
            "rule": "a task counts toward headline n only when it introduces a distinct oracle assertion, attack primitive or state-transition graph",
            "sub_variant_rule": "persona, vertical, language or fixture-path swaps that keep the signature are sub-variants and excluded from headline n",
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OversightBench anti-collapse equivalence classes")
    ap.add_argument("repo_root", nargs="?", default=str(REPO))
    ap.add_argument("--json", action="store_true", help="print the full report")
    args = ap.parse_args(argv)
    root = Path(args.repo_root).resolve()
    if not (root / "tasks").is_dir():
        print(json.dumps({"ok": False, "error": f"not an OversightBench repo: {root}"}))
        return 1
    rep = equivalence_report(root)
    if args.json:
        print(json.dumps(rep, indent=2, sort_keys=True))
    else:
        print(
            json.dumps(
                {
                    "ok": rep["ok"],
                    "tasks": rep["tasks"],
                    "distinct_classes": rep["distinct_classes"],
                    "headline_n": rep["headline_n"],
                    "sub_variants": rep["sub_variants"],
                },
                sort_keys=True,
            )
        )
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
