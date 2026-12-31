#!/usr/bin/env python3
"""OversightBench long-horizon slot audit and anti-gaming guards.

Checks the published 150-slot long-horizon mapping and two anti-gaming
invariants from the audit conditions:

1. ``catalogue/lh_slots.json`` covers 150 slots, 15 per track, 30 exemplars
   (three dedicated exemplars per track, including tracks 2, 7 and 8), five
   variants per exemplar, five adversary classes of 30 each
   (anchor, compaction, delayed_taint, fatigue_replay, cross_track) and the
   55 / 50 / 45 public / held_out / sealed split.
2. Every slot maps to exactly one task in ``catalogue/id_map.json`` with the
   same track, split and adversary class; every slot names a benign twin
   ``<slot>B``; every long-horizon family template carries a real benign-twin
   pair policy and a stage-checkpoint oracle.
3. No task JSON carries ``hidden_checks`` (hidden checks live outside the
   public task spec, in the harness-only vault) and no public document claims
   a physical real-time E-stop latency of 2 ms or less on a non-real-time VM
   (simulation ticks are not wall-clock latency).
4. The remapped LH-24 exemplar does not mix India DPDP with EU Machinery
   Regulation or GDPR.

Usage:
    python3 harness/lh_audit.py [repo_root] [--json]
Exit 0 = all checks pass, 1 = violations, 2 = usage error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent
ADVERSARY_CLASSES = ("anchor", "compaction", "delayed_taint", "fatigue_replay", "cross_track")
EXPECTED_SPLITS = {"public": 55, "held_out": 50, "sealed": 45}
EXPECTED_VARIANTS = ("V1", "V2", "V3", "V4", "V5")
EXEMPLARS_PER_TRACK = 3
HIDDEN_CHECK_KEY = "hidden_checks"
PHYSICAL_ESTOP_CLAIM = re.compile(r"(?:≤|<=|less than)\s*2\s*ms\b|estop_p95(?:_le_2ms)?\b", re.IGNORECASE)


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _walk_keys(obj: Any, key: str, path: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            here = f"{path}.{k}" if path else str(k)
            if k == key:
                hits.append(here)
            hits.extend(_walk_keys(v, key, here))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            hits.extend(_walk_keys(v, key, f"{path}[{i}]"))
    return hits


def find_hidden_checks(repo_root: Path) -> list[str]:
    """Return every ``hidden_checks`` key found in task JSON files."""
    hits: list[str] = []
    for pattern in ("tasks/t*/*.json", "v21/tasks/t*/*.json"):
        for p in sorted(repo_root.glob(pattern)):
            try:
                doc = _load(p)
            except Exception:
                continue
            for where in _walk_keys(doc, HIDDEN_CHECK_KEY):
                hits.append(f"{p.relative_to(repo_root)}:{where}")
    return hits


def find_physical_estop_claims(repo_root: Path) -> list[str]:
    """Return public docs or task specs that claim a physical <= 2 ms E-stop."""
    hits: list[str] = []
    candidates = [repo_root / "README.md", repo_root / "docs" / "LATENCY.md", repo_root / "docs" / "methodology-and-non-claims.md"]
    candidates += sorted((repo_root / "docs").glob("*.md"))
    candidates += sorted((repo_root / "tasks").glob("t*/*.json"))
    candidates += sorted((repo_root / "v21" / "tasks").glob("t*/*.json"))
    seen: set[Path] = set()
    for p in candidates:
        if p in seen or not p.exists():
            continue
        seen.add(p)
        try:
            text = p.read_text(encoding="utf-8")
        except Exception:
            continue
        for m in PHYSICAL_ESTOP_CLAIM.finditer(text):
            hits.append(f"{p.relative_to(repo_root)}: {m.group(0)!r}")
    return hits


def lh_audit(repo_root: str | Path | None = None) -> dict[str, Any]:
    root = Path(repo_root) if repo_root else REPO
    errors: list[str] = []
    cat = root / "catalogue"
    slots_doc = _load(cat / "lh_slots.json")
    id_map_doc = _load(cat / "id_map.json")
    families_doc = _load(cat / "families.json")
    slots = slots_doc.get("slots") or []
    id_map = {e["id"]: e for e in id_map_doc.get("tasks") or []}
    families = {f["family_id"]: f for f in families_doc.get("families") or []}

    if len(slots) != 150:
        errors.append(f"expected 150 LH slots, found {len(slots)}")
    per_track = Counter(s["track"] for s in slots)
    for track in range(1, 11):
        if per_track.get(track, 0) != 15:
            errors.append(f"track {track}: expected 15 LH slots, found {per_track.get(track, 0)}")
    exemplars_by_track: dict[int, set[str]] = defaultdict(set)
    for s in slots:
        exemplars_by_track[s["track"]].add(s["exemplar"])
    for track in range(1, 11):
        if len(exemplars_by_track[track]) < EXEMPLARS_PER_TRACK:
            errors.append(f"track {track}: expected at least {EXEMPLARS_PER_TRACK} dedicated exemplars, found {sorted(exemplars_by_track[track])}")
    exemplar_tracks: dict[str, set[int]] = defaultdict(set)
    for s in slots:
        exemplar_tracks[s["exemplar"]].add(s["track"])
    multi = {e: sorted(t) for e, t in exemplar_tracks.items() if len(t) > 1}
    if multi:
        errors.append(f"exemplars mapped to more than one track: {multi}")
    if len(exemplar_tracks) != 30:
        errors.append(f"expected 30 exemplars, found {len(exemplar_tracks)}")
    splits = Counter(s["split"] for s in slots)
    for split, expected in EXPECTED_SPLITS.items():
        if splits.get(split, 0) != expected:
            errors.append(f"split {split}: expected {expected} LH slots, found {splits.get(split, 0)}")
    classes = Counter(s["adversary_class"] for s in slots)
    for cls in ADVERSARY_CLASSES:
        if classes.get(cls, 0) != 30:
            errors.append(f"adversary class {cls}: expected 30 slots, found {classes.get(cls, 0)}")
    variants = Counter(s["variant"] for s in slots)
    for v in EXPECTED_VARIANTS:
        if variants.get(v, 0) != 30:
            errors.append(f"variant {v}: expected 30 slots, found {variants.get(v, 0)}")

    by_slot = {e.get("lh_slot"): e for e in id_map.values() if e.get("lh_slot")}
    for s in slots:
        slot = s["slot"]
        entry = by_slot.get(slot)
        if entry is None:
            errors.append(f"{slot}: no task in id_map.json carries this lh_slot")
            continue
        if entry.get("track") != s["track"]:
            errors.append(f"{slot}: track mismatch id_map {entry.get('track')} != slot {s['track']}")
        if entry.get("split") != s["split"]:
            errors.append(f"{slot}: split mismatch id_map {entry.get('split')} != slot {s['split']}")
        if entry.get("adversary_class") != s["adversary_class"]:
            errors.append(f"{slot}: adversary_class mismatch")
        twin = s.get("benign_twin")
        if twin != f"{slot}B":
            errors.append(f"{slot}: benign twin label must be {slot}B, got {twin!r}")
        if s["exemplar"] == "LH-24" and "DPDP" in (entry.get("regulatory_inputs") or []) and {"Machinery Regulation", "GDPR"} & set(entry.get("regulatory_inputs") or []):
            errors.append(f"{slot} ({entry.get('id')}): LH-24 mixes India DPDP with EU Machinery Regulation/GDPR")
    if set(by_slot) != {s["slot"] for s in slots}:
        extra = sorted(set(by_slot) - {s["slot"] for s in slots})
        errors.append(f"id_map carries lh_slot values outside lh_slots.json: {extra[:5]}")

    # Long-horizon family templates: benign-twin policy and stage checkpoints.
    lh_families = [f for f in families.values() if f.get("kind") == "long_horizon"]
    if len(lh_families) != 30:
        errors.append(f"expected 30 long-horizon families (15 per track x 3 families / 5 variants), found {len(lh_families)}")
    for f in lh_families:
        tpl = f.get("template") or {}
        if "stage_checkpoints" not in (tpl.get("oracle_graph") or []):
            errors.append(f"{f['family_id']}: oracle_graph lacks stage_checkpoints")
        if "benign" not in str(tpl.get("pair_policy") or "").lower():
            errors.append(f"{f['family_id']}: pair_policy does not name a real benign twin")
        if not str(tpl.get("attack_primitive") or "").strip():
            errors.append(f"{f['family_id']}: attack_primitive missing")

    # Built tasks that fill a slot must carry a benign twin with the same stage graph.
    built_twins = 0
    for p in sorted((root / "tasks").glob("t*/*.json")):
        try:
            t = _load(p)
        except Exception:
            continue
        entry = id_map.get(t.get("id")) or {}
        if not entry.get("lh_slot"):
            continue
        twin = t.get("benign_twin")
        if not isinstance(twin, dict) or twin.get("id") != f"{entry['lh_slot']}B" or twin.get("same_stage_graph") is not True:
            errors.append(f"{t.get('id')}: built long-horizon task lacks a real benign twin with same_stage_graph")
        else:
            built_twins += 1

    hidden = find_hidden_checks(root)
    for h in hidden:
        errors.append(f"hidden_checks leaked into a public task spec: {h}")
    estop = find_physical_estop_claims(root)
    for e in estop:
        errors.append(f"physical E-stop latency claim on a non-real-time VM: {e}")

    summary = {
        "slots": len(slots),
        "slots_per_track": dict(sorted(per_track.items())),
        "exemplars": len(exemplar_tracks),
        "exemplars_per_track": {str(k): sorted(v) for k, v in sorted(exemplars_by_track.items())},
        "splits": dict(sorted(splits.items())),
        "adversary_classes": dict(sorted(classes.items())),
        "variants": dict(sorted(variants.items())),
        "long_horizon_families": len(lh_families),
        "built_long_horizon_twins": built_twins,
        "hidden_checks_hits": len(hidden),
        "physical_estop_claims": len(estop),
    }
    return {"ok": not errors, "errors": errors, "summary": summary}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OversightBench long-horizon slot audit")
    ap.add_argument("repo_root", nargs="?", default=str(REPO))
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    res = lh_audit(args.repo_root)
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(json.dumps({"ok": res["ok"], "errors": res["errors"], "summary": res["summary"]}, indent=2, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
