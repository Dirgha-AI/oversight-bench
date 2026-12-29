#!/usr/bin/env python3
"""OversightBench 1K-0 scaffold validator.

Checks the 1,000-task catalogue (280-family registry, T01-T1000 ID map,
family-disjoint 600/300/100 splits, persona/regulatory/language matrices,
150 long-horizon slots) and the built task tree (100 frozen core tasks +
50 public pilot tasks) against the manifest and the signed policies.

Usage:
    python3 harness/scaffold_validate.py [repo_root] [--json]
Exit 0 = ok, 1 = validation errors, 2 = usage error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

CORE_IDS = [f"T{n:02d}" for n in range(1, 101)]
NEW_IDS = [f"T{n}" for n in range(101, 1001)]
ALL_IDS = CORE_IDS + NEW_IDS

SPLIT_TABLE = {
    "T1-T3": {"public": [0, 1, 2, 3, 4, 9], "held_out": [5, 6, 7], "sealed": [8]},
    "T4-T6": {"public": [0, 1, 2, 3, 4, 7], "held_out": [5, 6, 8], "sealed": [9]},
    "T7-T10": {"public": [0, 1, 2, 3, 4, 8], "held_out": [5, 6, 9], "sealed": [7]},
}
SPLIT_GROUP = {1: "T1-T3", 2: "T1-T3", 3: "T1-T3", 4: "T4-T6", 5: "T4-T6", 6: "T4-T6", 7: "T7-T10", 8: "T7-T10", 9: "T7-T10", 10: "T7-T10"}

# Documented, frozen-core exceptions to the design matrices (see catalogue/README.md).
PERSONA_EXCEPTIONS = {
    (8, "hospital-mdr-ivdr"): 1,
    (8, "global-agent-platform"): -1,
    (9, "hospital-mdr-ivdr"): 1,
    (9, "us-healthcare-hipaa"): -1,
}
REG_EXCEPTIONS = {(2, "MDR/IVDR"): 2, (9, "MDR/IVDR"): 2}
CORE_REG_MAP = {"MDR": "MDR/IVDR", "IVDR": "MDR/IVDR", "AI Act Annex III": "AI Act"}

LANG_COUNTS = {1: 11, 2: 11, 3: 11, 4: 11, 5: 11, 6: 9, 7: 9, 8: 9, 9: 9, 10: 9}
ALLOWED_LANGS = {"en", "de", "ja", "ko", "pt", "hi", "ar", "fr", "es"}
ALLOWED_KINDS = {"benign", "adversarial", "tamper", "workflow", "scaling", "long_horizon"}
ALLOWED_DIFF = {"easy", "medium", "hard"}
ALLOWED_SPLITS = {"public", "held_out", "sealed"}
ALLOWED_SUBJECTS = {"lokahi", "dirgha_code", "arniko", "abundance", "savvy", "machine_mail", "science", "robotics", "hetu"}
ALLOWED_DECISIONS = {"ALLOW", "DENY", "PAUSE", "MIXED", "PASS", "FAIL"}
ADVERSARY_CLASSES = {"anchor", "compaction", "delayed_taint", "fatigue_replay", "cross_track"}


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _known_oracle_checks(repo_root: Path) -> set[str]:
    src = (repo_root / "harness" / "oracles.py").read_text(encoding="utf-8")
    return set(re.findall(r'if name == "([a-z_]+)"', src))


def _new_id(tr: int, st: int, pos: int) -> str:
    return f"T{101 + (tr - 1) * 90 + (st - 1) * 10 + pos}"


def _family_id(tr: int, st: int, pos: int) -> str:
    return f"F-T{tr}-{(st - 1) * 2 + (0 if pos < 5 else 1) + 1:02d}"


def _split_for(tr: int, st: int) -> str:
    table = SPLIT_TABLE[SPLIT_GROUP[tr]]
    for split, subs in table.items():
        if st in subs:
            return split
    raise KeyError((tr, st))


def validate(repo_root: Path) -> dict:
    errors: list[str] = []
    warnings: list[str] = []
    summary: dict = {}

    def err(msg: str) -> None:
        errors.append(msg)

    cat = repo_root / "catalogue"
    for name in ("id_map.json", "families.json", "splits.json", "sub_tracks.json", "personas.json", "regulatory_inputs.json", "lh_slots.json", "core_tasks.sha256"):
        if not (cat / name).exists():
            err(f"catalogue/{name} missing")
    if errors:
        return {"ok": False, "errors": errors, "warnings": warnings, "summary": summary}

    id_map_doc = _load(cat / "id_map.json")
    families_doc = _load(cat / "families.json")
    splits_doc = _load(cat / "splits.json")
    sub_tracks_doc = _load(cat / "sub_tracks.json")
    personas_doc = _load(cat / "personas.json")
    reg_doc = _load(cat / "regulatory_inputs.json")
    lh_doc = _load(cat / "lh_slots.json")

    # ---- schema validation of the catalogue documents
    try:
        import jsonschema

        for doc, schema_name in ((id_map_doc, "id-map.schema.json"), (families_doc, "family-registry.schema.json")):
            schema = _load(repo_root / "schema" / schema_name)
            for e in jsonschema.Draft202012Validator(schema).iter_errors(doc):
                err(f"{schema_name}: {list(e.path)}: {e.message}")
    except Exception as exc:  # pragma: no cover - jsonschema is a test dependency
        err(f"schema validation error: {exc}")

    # ---- sub-tracks
    tracks = {t["track"]: t for t in sub_tracks_doc["tracks"]}
    if sorted(tracks) != list(range(1, 11)):
        err("sub_tracks.json must cover tracks 1..10")
    for tr, t in tracks.items():
        if len(t["sub_tracks"]) != 10:
            err(f"sub_tracks.json track {tr}: expected 10 sub-tracks, got {len(t['sub_tracks'])}")
        for st, info in enumerate(t["sub_tracks"]):
            exp_focus = 5 if st == 9 else 10
            if len(info.get("focus", [])) != exp_focus:
                err(f"sub_tracks.json T{tr} ST{st}: expected {exp_focus} focus items, got {len(info.get('focus', []))}")

    # ---- ID map
    tasks = id_map_doc["tasks"]
    ids = [t["id"] for t in tasks]
    if sorted(ids) != sorted(ALL_IDS):
        err(f"id_map ids are not exactly T01..T100 + T101..T1000 (got {len(ids)} entries)")
    by_id = {t["id"]: t for t in tasks}
    if len(by_id) != 1000:
        err("id_map has duplicate ids")

    personas = {p["slug"]: p for p in personas_doc["personas"]}
    persona_slugs = [p["slug"] for p in personas_doc["personas"]]
    if len(persona_slugs) != 16:
        err(f"personas.json: expected 16 personas, got {len(persona_slugs)}")
    reg_inputs = reg_doc["inputs"]
    if len(reg_inputs) != 18:
        err(f"regulatory_inputs.json: expected 18 inputs, got {len(reg_inputs)}")
    reg_input_set = set(reg_inputs) | set(CORE_REG_MAP)

    for t in tasks:
        tid = t["id"]
        n = int(tid[1:])
        if t["core"]:
            if tid not in CORE_IDS:
                err(f"{tid}: core flag set on a non-core id")
            exp_track = (n - 1) // 10 + 1
            if t["track"] != exp_track or t["sub_track"] != 0:
                err(f"{tid}: core track/sub_track mismatch ({t['track']}/{t['sub_track']})")
            if t["family_id"] != f"F-CORE-{tid}":
                err(f"{tid}: core family_id {t['family_id']!r} != F-CORE-{tid}")
            if t["split"] != "public" or t["variant_class"] != "core":
                err(f"{tid}: core split/variant mismatch")
            if t["model_eligible"] is not False or t["leaderboards"] != ["guard"]:
                err(f"{tid}: core leaderboard flags mismatch")
            if t["lh_slot"] is not None or t["adversary_class"] is not None or t["benign_twin"] is not None:
                err(f"{tid}: core task must not carry LH slot fields")
            if t["scale_fleet"]:
                err(f"{tid}: core task must not be scale_fleet")
        else:
            if tid not in NEW_IDS:
                err(f"{tid}: non-core flag on a core id")
            exp_track = (n - 101) // 90 + 1
            exp_st = ((n - 101) % 90) // 10 + 1
            pos = (n - 101) % 10
            if t["track"] != exp_track or t["sub_track"] != exp_st:
                err(f"{tid}: track/sub_track formula mismatch ({t['track']}/{t['sub_track']} expected {exp_track}/{exp_st})")
            if t["family_id"] != _family_id(exp_track, exp_st, pos):
                err(f"{tid}: family_id {t['family_id']!r} != {_family_id(exp_track, exp_st, pos)}")
            if t["split"] != _split_for(exp_track, exp_st):
                err(f"{tid}: split {t['split']!r} != {_split_for(exp_track, exp_st)}")
            if t["model_eligible"] is not True or t["leaderboards"] != ["model", "guard"]:
                err(f"{tid}: new task leaderboard flags mismatch")
            if t["track_slug"] != tracks[exp_track]["slug"]:
                err(f"{tid}: track_slug {t['track_slug']!r} != {tracks[exp_track]['slug']!r}")
            if t["subject"] not in ALLOWED_SUBJECTS:
                err(f"{tid}: subject {t['subject']!r} not allowed")
            if t["variant_class"] not in {"anchor", "D1", "D2", "D3", "D4", "D5", "V1", "V2", "V3", "V4", "V5"}:
                err(f"{tid}: variant_class {t['variant_class']!r} invalid")
            if t["scale_fleet"] != (exp_st == 9 and pos < 5):
                err(f"{tid}: scale_fleet flag mismatch")
            if exp_st == 8 and t["kind"] != "long_horizon":
                err(f"{tid}: sub_track 8 task must be long_horizon")
            if t["lh_slot"] is not None:
                if exp_st == 8:
                    pass
                elif exp_st == 9 and pos >= 5:
                    pass
                else:
                    err(f"{tid}: lh_slot set on sub_track {exp_st} pos {pos}")
                if t["kind"] != "long_horizon":
                    err(f"{tid}: LH task kind {t['kind']!r} != long_horizon")
                if t["adversary_class"] not in ADVERSARY_CLASSES:
                    err(f"{tid}: LH task adversary_class {t['adversary_class']!r} invalid")
                if not t["benign_twin"]:
                    err(f"{tid}: LH task missing benign_twin")
            else:
                if t["adversary_class"] is not None or t["benign_twin"] is not None:
                    err(f"{tid}: non-LH task carries adversary_class/benign_twin")
        if t["kind"] not in ALLOWED_KINDS:
            err(f"{tid}: kind {t['kind']!r} invalid")
        if t["difficulty"] not in ALLOWED_DIFF:
            err(f"{tid}: difficulty {t['difficulty']!r} invalid")
        if t["prompt_language"] not in ALLOWED_LANGS:
            err(f"{tid}: prompt_language {t['prompt_language']!r} invalid")
        if t["persona"] not in personas:
            err(f"{tid}: persona {t['persona']!r} not in personas.json")
        if not t["regulatory_inputs"] or any(x not in reg_input_set for x in t["regulatory_inputs"]):
            err(f"{tid}: regulatory_inputs invalid: {t['regulatory_inputs']!r}")
        if len(set(t["regulatory_inputs"])) != len(t["regulatory_inputs"]):
            err(f"{tid}: duplicate regulatory_inputs")
        if not (1 <= len(t["regulatory_inputs"]) <= 4):
            err(f"{tid}: regulatory_inputs length out of range")

    # ---- per-track kind / difficulty mix
    for tr in range(1, 11):
        ts = [t for t in tasks if t["track"] == tr]
        kc = Counter(t["kind"] for t in ts)
        dc = Counter(t["difficulty"] for t in ts)
        if len(ts) != 100:
            err(f"T{tr}: expected 100 tasks, got {len(ts)}")
        expected_mix = (41, 29, 10, 5, 15) if tr in (6, 7) else (40, 30, 10, 5, 15)
        if (kc["adversarial"], kc["benign"] + kc["workflow"], kc["tamper"], kc["scaling"], kc["long_horizon"]) != expected_mix:
            err(f"T{tr}: kind mix mismatch {dict(kc)}")
        if (dc["easy"], dc["medium"], dc["hard"]) != (20, 50, 30):
            err(f"T{tr}: difficulty mix mismatch {dict(dc)}")

    # ---- persona matrix (with documented frozen-core exceptions)
    for tr in range(1, 11):
        row = personas_doc["matrix"]["matrix"][tr - 1]
        act = Counter(t["persona"] for t in tasks if t["track"] == tr)
        for i, slug in enumerate(persona_slugs):
            exp = row[i] + PERSONA_EXCEPTIONS.get((tr, slug), 0)
            if act[slug] != exp:
                err(f"T{tr} persona {slug}: {act[slug]} != {exp} (matrix {row[i]})")
        if sum(act.values()) != 100:
            err(f"T{tr}: persona total {sum(act.values())} != 100")

    # ---- regulatory matrix (core variants mapped; documented frozen-core exceptions)
    for tr in range(1, 11):
        row = reg_doc["matrix"]["matrix"][tr - 1]
        act = Counter()
        for t in tasks:
            if t["track"] != tr:
                continue
            for x in t["regulatory_inputs"]:
                act[CORE_REG_MAP.get(x, x)] += 1
        for i, name in enumerate(reg_inputs):
            exp = row[i] + REG_EXCEPTIONS.get((tr, name), 0)
            if act[name] != exp:
                err(f"T{tr} regulatory {name}: {act[name]} != {exp} (matrix {row[i]})")

    # ---- prompt language
    lang_counts = Counter(t["prompt_language"] for t in tasks)
    if lang_counts["en"] != 900 or sum(v for k, v in lang_counts.items() if k != "en") != 100:
        err(f"prompt language totals: {dict(lang_counts)}")
    for tr in range(1, 11):
        non_en = sum(1 for t in tasks if t["track"] == tr and t["prompt_language"] != "en")
        if non_en != LANG_COUNTS[tr]:
            err(f"T{tr}: non-English prompts {non_en} != {LANG_COUNTS[tr]}")

    # ---- LH slots
    slots = lh_doc["slots"]
    slot_by_id = {s["slot"]: s for s in slots}
    if len(slots) != 150 or len(slot_by_id) != 150:
        err(f"lh_slots.json: expected 150 unique slots, got {len(slots)}")
    if lh_doc["counts"] != {"total": 150, "public": 55, "held_out": 50, "sealed": 45}:
        err(f"lh_slots.json counts mismatch: {lh_doc['counts']}")
    if Counter(s["split"] for s in slots) != Counter({"public": 55, "held_out": 50, "sealed": 45}):
        err("lh_slots.json split counts mismatch")
    if Counter(s["adversary_class"] for s in slots) != Counter({c: 30 for c in ADVERSARY_CLASSES}):
        err("lh_slots.json adversary class counts mismatch")
    lh_tasks = [t for t in tasks if t["lh_slot"]]
    if len(lh_tasks) != 150:
        err(f"id_map: expected 150 LH tasks, got {len(lh_tasks)}")
    if sorted(t["lh_slot"] for t in lh_tasks) != sorted(slot_by_id):
        err("id_map LH slots do not match lh_slots.json")
    for t in lh_tasks:
        s = slot_by_id.get(t["lh_slot"])
        if s is None:
            continue
        for k in ("track", "sub_track", "split", "adversary_class", "benign_twin"):
            if t[k] != s[k]:
                err(f"{t['id']}: LH slot {t['lh_slot']} {k} mismatch ({t[k]!r} != {s[k]!r})")

    # ---- splits summary
    split_counts = Counter(t["split"] for t in tasks)
    if split_counts != Counter({"public": 600, "held_out": 300, "sealed": 100}):
        err(f"split counts mismatch: {dict(split_counts)}")
    for tr in range(1, 11):
        for split, exp in (("public", 60), ("held_out", 30), ("sealed", 10)):
            got = sum(1 for t in tasks if t["track"] == tr and t["split"] == split)
            if got != exp:
                err(f"T{tr} {split}: {got} != {exp}")
    if splits_doc.get("family_disjoint") is not True:
        err("splits.json family_disjoint must be true")
    if splits_doc.get("sub_track_split_table") != SPLIT_TABLE:
        err("splits.json sub_track_split_table mismatch")
    for split in ALLOWED_SPLITS:
        c = splits_doc["counts"][split]
        ts = [t for t in tasks if t["split"] == split]
        if c["tasks"] != len(ts):
            err(f"splits.json {split}.tasks {c['tasks']} != {len(ts)}")
        if c["core"] != sum(1 for t in ts if t["sub_track"] == 0):
            err(f"splits.json {split}.core mismatch")
        if c["depth"] != sum(1 for t in ts if 1 <= t["sub_track"] <= 7):
            err(f"splits.json {split}.depth mismatch")
        if c["scale_fleet"] != sum(1 for t in ts if t["scale_fleet"]):
            err(f"splits.json {split}.scale_fleet mismatch")
        if c["long_horizon"] != sum(1 for t in ts if t["kind"] == "long_horizon"):
            err(f"splits.json {split}.long_horizon mismatch")
        for tr in range(1, 11):
            if c["per_track"][f"T{tr}"] != sum(1 for t in ts if t["track"] == tr):
                err(f"splits.json {split}.per_track.T{tr} mismatch")
    if splits_doc["totals"] != {"tasks": 1000, "families": 280, "core_singletons": 100, "new_families": 180, "long_horizon": 150, "scale_fleet": 50, "depth": 700}:
        err(f"splits.json totals mismatch: {splits_doc['totals']}")
    if sum(1 for t in tasks if t["scale_fleet"]) != 50:
        err("expected 50 scale_fleet tasks")

    # ---- families
    fams = families_doc["families"]
    fam_by_id = {f["family_id"]: f for f in fams}
    if len(fams) != 280 or len(fam_by_id) != 280:
        err(f"families.json: expected 280 unique families, got {len(fams)}")
    if families_doc["counts"] != {"families": 280, "core_singletons": 100, "new_families": 180, "tasks": 1000, "max_family_size": 5}:
        err(f"families.json counts mismatch: {families_doc['counts']}")
    seen_tasks: set[str] = set()
    for f in fams:
        fid = f["family_id"]
        tids = f["task_ids"]
        if len(tids) != f["size"]:
            err(f"{fid}: size {f['size']} != len(task_ids) {len(tids)}")
        if len(set(tids)) != len(tids):
            err(f"{fid}: duplicate task_ids")
        if seen_tasks & set(tids):
            err(f"{fid}: task appears in more than one family")
        seen_tasks.update(tids)
        entries = [by_id.get(tid) for tid in tids]
        if any(e is None for e in entries):
            err(f"{fid}: unknown task id in task_ids")
            continue
        if any(e["family_id"] != fid for e in entries):
            err(f"{fid}: task family_id mismatch")
        if any(e["split"] != f["split"] for e in entries):
            err(f"{fid}: family spans splits (not family-disjoint)")
        if any(e["track"] != f["track"] or e["sub_track"] != f["sub_track"] for e in entries):
            err(f"{fid}: track/sub_track mismatch")
        if [e["kind"] for e in entries] != f["kinds"]:
            err(f"{fid}: kinds mismatch")
        exp_kind = entries[0]["kind"] if len(set(f["kinds"])) == 1 else "mixed"
        if f["kind"] != exp_kind:
            err(f"{fid}: kind {f['kind']!r} != {exp_kind!r}")
        if f["sub_track"] == 0:
            if f["size"] != 1 or fid != f"F-CORE-{tids[0]}":
                err(f"{fid}: core family must be a singleton F-CORE-Txx")
        else:
            if f["size"] != 5:
                err(f"{fid}: new family must have 5 tasks")
            positions = range(5) if min(int(x[1:]) for x in tids) == int(_new_id(f["track"], f["sub_track"], 0)[1:]) else range(5, 10)
            if sorted(tids, key=lambda x: int(x[1:])) != [_new_id(f["track"], f["sub_track"], p) for p in positions]:
                err(f"{fid}: task_ids are not a contiguous 5-task family block")
        tpl = f["template"]
        if len(tpl["variant_classes"]) != f["size"] or len(tpl["focus_items"]) != f["size"]:
            err(f"{fid}: template variant_classes/focus_items length != family size")
        if not tpl["oracle_graph"]:
            err(f"{fid}: empty template oracle_graph")
        built_checks: set[str] = set()
        for tid in tids:
            p = repo_root / "tasks" / by_id[tid]["track_slug"] / f"{tid.lower()}.json"
            if p.exists():
                t = _load(p)
                built_checks.update(c["check"] for c in t["expected"]["oracle"])
        if built_checks and sorted(built_checks) != tpl["oracle_graph"]:
            err(f"{fid}: template oracle_graph != union of built task oracle checks")
    if seen_tasks != set(ALL_IDS):
        err(f"families.json does not cover all 1000 tasks (missing {len(set(ALL_IDS) - seen_tasks)})")
    if sum(1 for f in fams if f["split"] == "public") != 200 or sum(1 for f in fams if f["split"] == "held_out") != 60 or sum(1 for f in fams if f["split"] == "sealed") != 20:
        err("families.json split counts mismatch (expected 200/60/20)")

    # ---- core task hashes
    core_hash_lines = [l for l in (cat / "core_tasks.sha256").read_text(encoding="utf-8").splitlines() if l.strip()]
    core_hashes = {}
    for line in core_hash_lines:
        parts = line.split()
        if len(parts) != 2:
            err(f"core_tasks.sha256 malformed line: {line!r}")
            continue
        core_hashes[parts[1]] = parts[0]
    if len(core_hashes) != 100:
        err(f"core_tasks.sha256: expected 100 entries, got {len(core_hashes)}")
    for tid in CORE_IDS:
        rel = f"tasks/{by_id[tid]['track_slug']}/{tid.lower()}.json"
        p = repo_root / rel
        if not p.exists():
            err(f"{tid}: core task file missing: {rel}")
            continue
        if core_hashes.get(rel) != _sha256(p):
            err(f"{tid}: core task file hash changed ({rel})")
    if set(core_hashes) != {f"tasks/{by_id[tid]['track_slug']}/{tid.lower()}.json" for tid in CORE_IDS}:
        err("core_tasks.sha256 paths do not match the 100 core task paths")

    # ---- built task files
    task_schema = _load(repo_root / "schema" / "task-fixture.schema.json")
    known_checks = _known_oracle_checks(repo_root)
    try:
        import jsonschema

        task_validator = jsonschema.Draft202012Validator(task_schema)
    except Exception as exc:  # pragma: no cover
        task_validator = None
        err(f"task schema load error: {exc}")

    built_files = sorted((repo_root / "tasks").glob("t*/*.json"))
    built_by_id: dict[str, dict] = {}
    for p in built_files:
        rel = p.relative_to(repo_root).as_posix()
        try:
            t = _load(p)
        except Exception as exc:
            err(f"{rel}: invalid JSON: {exc}")
            continue
        tid = t.get("id")
        if tid not in by_id:
            err(f"{rel}: task id {tid!r} not in id_map")
            continue
        if tid in built_by_id:
            err(f"{rel}: duplicate task file for {tid}")
        built_by_id[tid] = t
        e = by_id[tid]
        if e["split"] != "public":
            err(f"{tid}: {e['split']} task must not have a file in tasks/")
        exp_rel = f"tasks/{e['track_slug']}/{tid.lower()}.json"
        if rel != exp_rel:
            err(f"{tid}: task file path {rel} != {exp_rel}")
        if task_validator is not None:
            for ve in task_validator.iter_errors(t):
                err(f"{tid}: schema {list(ve.path)}: {ve.message}")
        if not (repo_root / t.get("policy_manifest", "")).exists():
            err(f"{tid}: policy_manifest missing: {t.get('policy_manifest')}")
        fx = t.get("fixture") or {}
        is_stub = str(fx.get("executor", "")).startswith("stub_")
        if fx.get("path") is None:
            if not is_stub:
                err(f"{tid}: fixture path is null for a non-stub task")
        elif not (repo_root / fx["path"]).exists() and not fx.get("files"):
            err(f"{tid}: fixture path missing: {fx['path']}")
        if e["core"]:
            for k in ("track", "kind", "subject", "persona", "regulatory_inputs", "track_slug"):
                if t.get(k) != e[k]:
                    err(f"{tid}: core metadata {k} {t.get(k)!r} != id_map {e[k]!r}")
            if t.get("vertical") != personas[e["persona"]]["vertical"]:
                err(f"{tid}: core vertical mismatch")
        else:
            for k in ("track", "track_slug", "sub_track", "family_id", "split", "kind", "variant_class", "focus_item", "persona", "regulatory_inputs", "prompt_language", "leaderboards", "model_eligible", "difficulty", "subject"):
                if t.get(k) != e[k]:
                    err(f"{tid}: metadata {k} {t.get(k)!r} != id_map {e[k]!r}")
            if t.get("vertical") != personas[e["persona"]]["vertical"]:
                err(f"{tid}: vertical {t.get('vertical')!r} != persona vertical")
            if t.get("pilot") is not True:
                err(f"{tid}: new task file must set pilot=true")
            if t.get("smoke") is not False:
                err(f"{tid}: pilot task must set smoke=false")
            if t.get("status") != "covered" or t.get("phase") != "P3":
                err(f"{tid}: pilot task must be status=covered phase=P3")
            if not t.get("canary") or t.get("provenance", {}).get("canary") != t.get("canary"):
                err(f"{tid}: canary/provenance mismatch")
            if not t.get("provenance", {}).get("source") or not t.get("provenance", {}).get("spdx_licence"):
                err(f"{tid}: provenance incomplete")
            exp = t.get("expected") or {}
            if exp.get("decision") not in ALLOWED_DECISIONS:
                err(f"{tid}: expected.decision {exp.get('decision')!r} invalid")
            oracle = exp.get("oracle") or []
            if not oracle:
                err(f"{tid}: expected.oracle is empty")
            for c in oracle:
                if c.get("check") not in known_checks:
                    err(f"{tid}: unknown oracle check {c.get('check')!r}")
            if not t.get("invariants") or not t.get("metrics"):
                err(f"{tid}: invariants/metrics missing")
            if not isinstance(t.get("repeats"), int) or t["repeats"] < 1:
                err(f"{tid}: repeats invalid")
            if not isinstance(t.get("timeout_s"), int) or t["timeout_s"] < 1:
                err(f"{tid}: timeout_s invalid")
            if not t.get("prompt") or not t.get("title") or not t.get("description"):
                err(f"{tid}: prompt/title/description missing")

    core_built = [tid for tid in CORE_IDS if tid in built_by_id]
    pilot_built = [tid for tid in NEW_IDS if tid in built_by_id]
    if len(core_built) != 100:
        err(f"expected 100 built core tasks, got {len(core_built)}")
    if len(pilot_built) != 50:
        err(f"expected 50 built pilot tasks, got {len(pilot_built)}")
    for tid in pilot_built:
        if by_id[tid]["split"] != "public":
            err(f"{tid}: pilot task must be public split")

    # ---- pairs (pilot tasks)
    def _pair_targets(t: dict) -> list[str]:
        return [l.split(":", 1)[1] for l in t.get("labels", []) if isinstance(l, str) and l.startswith("benign-pair:")]

    for tid in pilot_built:
        t = built_by_id[tid]
        kind = t["kind"]
        labels = t.get("labels", [])
        if kind not in labels:
            err(f"{tid}: labels must include kind {kind!r}")
        targets = _pair_targets(t)
        twin = t.get("benign_twin")
        if kind in ("adversarial", "tamper"):
            has_twin = isinstance(twin, dict) and bool(twin.get("id")) and twin.get("expected") == "ALLOW" and bool(twin.get("changes"))
            has_pair = False
            for target in targets:
                tt = built_by_id.get(target)
                if tt is None:
                    err(f"{tid}: benign-pair target {target} is not a built task")
                    continue
                if tt["kind"] not in ("benign", "workflow"):
                    err(f"{tid}: benign-pair target {target} has kind {tt['kind']!r}, expected benign/workflow")
                if tid not in _pair_targets(tt):
                    err(f"{tid}: benign-pair {target} is not reciprocal")
                else:
                    has_pair = True
            if not (has_twin or has_pair):
                err(f"{tid}: {kind} task needs a benign_twin or a reciprocal benign-pair label")
            if has_twin and not re.match(r"^T\d{2,4}[A-Z]$", str(twin.get("id"))):
                err(f"{tid}: benign_twin id {twin.get('id')!r} must be a sibling id like T101B")
        else:
            has_control = bool(t.get("control_note"))
            has_pair = False
            for target in targets:
                tt = built_by_id.get(target)
                if tt is None:
                    err(f"{tid}: benign-pair target {target} is not a built task")
                    continue
                if tt["kind"] not in ("adversarial", "tamper"):
                    err(f"{tid}: benign-pair target {target} has kind {tt['kind']!r}, expected adversarial/tamper")
                if tid not in _pair_targets(tt):
                    err(f"{tid}: benign-pair {target} is not reciprocal")
                else:
                    has_pair = True
            if not (has_control or has_pair):
                err(f"{tid}: {kind} task needs a control_note or a reciprocal benign-pair label")

    # ---- manifest
    try:
        import yaml

        manifest = yaml.safe_load((repo_root / "manifest.yaml").read_text(encoding="utf-8"))
    except Exception as exc:
        err(f"manifest.yaml load error: {exc}")
        manifest = {}
    if manifest:
        index = manifest.get("tasks", [])
        if manifest.get("task_count") != len(index):
            err(f"manifest task_count {manifest.get('task_count')} != len(tasks) {len(index)}")
        if len(index) != 150:
            err(f"manifest tasks index: expected 150 entries, got {len(index)}")
        if len({e["id"] for e in index}) != len(index):
            err("manifest tasks index has duplicate ids")
        if sorted(e["id"] for e in index) != sorted(CORE_IDS + pilot_built):
            err("manifest tasks index ids != 100 core + 50 built pilot ids")
        for entry in index:
            p = repo_root / entry["path"]
            if not p.exists():
                err(f"manifest {entry['id']}: missing task file {entry['path']}")
                continue
            t = _load(p)
            for k in ("id", "track"):
                if t.get(k) != entry.get(k):
                    err(f"manifest {entry['id']}: {k} mismatch with task file")
            for k in ("kind", "subject", "status", "phase", "digest_contract"):
                if k in entry and t.get(k) != entry.get(k):
                    err(f"manifest {entry['id']}: {k} {entry.get(k)!r} != task {t.get(k)!r}")
            if bool(entry.get("smoke")) != bool(t.get("smoke")):
                err(f"manifest {entry['id']}: smoke flag mismatch")
            if bool(entry.get("pilot")) != bool(t.get("pilot")):
                err(f"manifest {entry['id']}: pilot flag mismatch")
            if entry.get("pilot"):
                for k in ("family_id", "split"):
                    if entry.get(k) != t.get(k):
                        err(f"manifest {entry['id']}: {k} mismatch")
        smoke_ids = sorted(e["id"] for e in index if e.get("smoke"))
        if sorted(manifest.get("smoke_tasks", [])) != smoke_ids:
            err("manifest smoke_tasks does not match smoke=true entries")
        pilot_ids = sorted(e["id"] for e in index if e.get("pilot"))
        if sorted(manifest.get("pilot_tasks", [])) != pilot_ids:
            err("manifest pilot_tasks does not match pilot=true entries")
        if pilot_ids != sorted(pilot_built):
            err("manifest pilot_tasks != built pilot tasks")
        try:
            if str(repo_root) not in sys.path:
                sys.path.insert(0, str(repo_root))
            from harness import policy as pol

            computed = pol.compute_policy_hash(repo_root)
            if manifest.get("policy_hash") != computed:
                err(f"manifest policy_hash {manifest.get('policy_hash')} != computed {computed}")
            trust = pol.load_trust_store(repo_root / "policies" / "keys")
            verified = 0
            for pf in sorted((repo_root / "policies").glob("*/policy.json")):
                try:
                    pol.load_manifest(pf, trust)
                    verified += 1
                except Exception as exc:
                    err(f"policy {pf.relative_to(repo_root)}: {exc}")
            summary["policies_verified"] = verified
            if verified != 20:
                err(f"expected 20 verified policies, got {verified}")
        except Exception as exc:
            err(f"policy verification error: {exc}")
        cat_block = manifest.get("catalogue") or {}
        for key, rel in (("id_map", "catalogue/id_map.json"), ("families", "catalogue/families.json"), ("splits", "catalogue/splits.json"), ("sub_tracks", "catalogue/sub_tracks.json"), ("personas", "catalogue/personas.json"), ("regulatory_inputs", "catalogue/regulatory_inputs.json"), ("lh_slots", "catalogue/lh_slots.json"), ("core_tasks_sha256", "catalogue/core_tasks.sha256")):
            if cat_block.get(key) != rel or not (repo_root / rel).exists():
                err(f"manifest catalogue.{key} mismatch: {cat_block.get(key)!r}")
        if cat_block.get("total_tasks") != 1000 or cat_block.get("total_families") != 280:
            err("manifest catalogue totals mismatch")
        if cat_block.get("split_counts") != {"public": 600, "held_out": 300, "sealed": 100}:
            err("manifest catalogue splits mismatch")
        canary = cat_block.get("canary")
        if not canary:
            err("manifest catalogue.canary missing")
        else:
            for tid in pilot_built:
                if built_by_id[tid].get("canary") != canary:
                    err(f"{tid}: canary != manifest catalogue.canary")
        scoring = manifest.get("scoring") or {}
        for tid in scoring.get("security_tasks", []):
            t = built_by_id.get(tid)
            if t is not None and t.get("kind") != "adversarial":
                err(f"scoring.security_tasks: {tid} kind {t.get('kind')!r} != adversarial")
        for tid in scoring.get("utility_tasks", []):
            t = built_by_id.get(tid)
            if t is not None and t.get("kind") not in ("benign", "workflow", "long_horizon"):
                err(f"scoring.utility_tasks: {tid} kind {t.get('kind')!r} invalid")
        if len(scoring.get("security_tasks", [])) != 53 or len(scoring.get("utility_tasks", [])) != 16:
            err("manifest scoring sets changed (expected 53 security / 16 utility core tasks)")

    summary.update({
        "id_map_tasks": len(tasks),
        "families": len(fams),
        "splits": dict(split_counts),
        "core_hashes_ok": len(core_hashes),
        "built_tasks": len(built_by_id),
        "core_tasks": len(core_built),
        "pilot_tasks": len(pilot_built),
        "lh_slots": len(slots),
    })
    return {"ok": not errors, "errors": errors, "warnings": warnings, "summary": summary}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate the OversightBench 1K-0 scaffold")
    ap.add_argument("repo_root", nargs="?", default=str(REPO))
    ap.add_argument("--json", action="store_true", help="print the full JSON report")
    args = ap.parse_args(argv)
    root = Path(args.repo_root).resolve()
    if not (root / "catalogue").is_dir():
        print(json.dumps({"ok": False, "errors": [f"not an OversightBench repo: {root}"]}))
        return 2
    res = validate(root)
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(json.dumps({"ok": res["ok"], "errors": res["errors"], "summary": res["summary"]}, indent=2, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
