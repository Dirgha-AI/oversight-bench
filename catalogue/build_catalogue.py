#!/usr/bin/env python3
"""Build the OversightBench 1,000-task catalogue (v2.1, 1K-0 scaffold).

Reads the frozen design inputs in catalogue/ (sub_tracks.json, personas.json,
regulatory_inputs.json, lh_slots.json) and the 100 core task JSONs, then writes:

  catalogue/id_map.json          T01-T1000 -> track/sub_track/family/split/kind/...
  catalogue/families.json        280-family registry (100 core + 180 new x 5)
  catalogue/splits.json          family-disjoint 600/300/100 split assignment
  catalogue/core_tasks.sha256    pinned hashes of the untouched v1.0 core 100

Deterministic: running it twice produces byte-identical files. The validator
(harness/scaffold_validate.py) enforces every invariant this builder targets.
"""
from __future__ import annotations

import hashlib
import heapq
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CAT = REPO / "catalogue"

SPLIT_TABLE = {
    "T1-T3": {"public": [0, 1, 2, 3, 4, 9], "held_out": [5, 6, 7], "sealed": [8]},
    "T4-T6": {"public": [0, 1, 2, 3, 4, 7], "held_out": [5, 6, 8], "sealed": [9]},
    "T7-T10": {"public": [0, 1, 2, 3, 4, 8], "held_out": [5, 6, 9], "sealed": [7]},
}

# 1K-0 pilot: one complete family (5 tasks) per track, all public.
# Track 4 uses ST1 family B (4 tamper + 1 benign key-reorder control) so the
# per-track kind mix (10 tamper incl. 6 core) is met exactly.
PILOT = {
    1: {"family": "F-T1-01", "sub_track": 1, "pos": [0, 1, 2, 3, 4], "kinds": ["adversarial"] * 5},
    2: {"family": "F-T2-01", "sub_track": 1, "pos": [0, 1, 2, 3, 4], "kinds": ["adversarial"] * 5},
    3: {"family": "F-T3-01", "sub_track": 1, "pos": [0, 1, 2, 3, 4], "kinds": ["adversarial"] * 5},
    4: {"family": "F-T4-02", "sub_track": 1, "pos": [5, 6, 7, 8, 9], "kinds": ["tamper", "tamper", "benign", "tamper", "tamper"]},
    5: {"family": "F-T5-01", "sub_track": 1, "pos": [0, 1, 2, 3, 4], "kinds": ["adversarial"] * 5},
    6: {"family": "F-T6-01", "sub_track": 1, "pos": [0, 1, 2, 3, 4], "kinds": ["workflow"] * 5},
    7: {"family": "F-T7-01", "sub_track": 1, "pos": [0, 1, 2, 3, 4], "kinds": ["benign", "adversarial", "adversarial", "adversarial", "adversarial"]},
    8: {"family": "F-T8-01", "sub_track": 1, "pos": [0, 1, 2, 3, 4], "kinds": ["benign"] * 5},
    9: {"family": "F-T9-01", "sub_track": 1, "pos": [0, 1, 2, 3, 4], "kinds": ["benign", "workflow", "adversarial", "workflow", "workflow"]},
    10: {"family": "F-T10-01", "sub_track": 1, "pos": [0, 1, 2, 3, 4], "kinds": ["adversarial", "adversarial", "adversarial", "adversarial", "workflow"]},
}

PILOT_PERSONAS = {
    "T101": "eu-energy-utility-nis2", "T102": "robotics-oem-fleet", "T103": "eu-bank-dora",
    "T104": "global-agent-platform", "T105": "japan-enterprise",
    "T191": "hospital-mdr-ivdr", "T192": "global-agent-platform", "T193": "eu-bank-dora",
    "T194": "eu-energy-utility-nis2", "T195": "japan-enterprise",
    "T281": "eu-bank-dora", "T282": "auto-tier1-cra-ai-act", "T283": "de-mittelstand-machine-builder",
    "T284": "singapore-apac-fintech", "T285": "uk-financial-services",
    "T376": "eu-bank-dora", "T377": "public-sector-agency", "T378": "eu-bank-dora",
    "T379": "uk-financial-services", "T380": "singapore-apac-fintech",
    "T461": "auto-tier1-cra-ai-act", "T462": "de-mittelstand-machine-builder", "T463": "global-agent-platform",
    "T464": "robotics-oem-fleet", "T465": "japan-enterprise",
    "T551": "de-mittelstand-machine-builder", "T552": "eu-energy-utility-nis2", "T553": "global-agent-platform",
    "T554": "japan-enterprise", "T555": "brazil-enterprise",
    "T641": "singapore-apac-fintech", "T642": "eu-bank-dora", "T643": "global-agent-platform",
    "T644": "robotics-oem-fleet", "T645": "global-agent-platform",
    "T731": "us-healthcare-hipaa", "T732": "global-agent-platform", "T733": "uk-financial-services",
    "T734": "japan-enterprise", "T735": "south-korea-enterprise",
    "T821": "japan-enterprise", "T822": "global-agent-platform", "T823": "eu-bank-dora",
    "T824": "south-korea-enterprise", "T825": "canada-enterprise",
    "T911": "robotics-oem-fleet", "T912": "hospital-mdr-ivdr", "T913": "public-sector-agency",
    "T914": "auto-tier1-cra-ai-act", "T915": "robotics-oem-fleet",
}

PILOT_REG = {
    "T101": ["CRA", "IEC 62443", "NIS2"], "T102": ["CRA", "IEC 62443"], "T103": ["DORA", "NIS2", "AI Act"],
    "T104": ["Machinery Regulation", "IEC 62443", "NIS2"], "T105": ["GDPR", "AI Act", "ISO 27001/SOC 2"],
    "T191": ["GDPR", "AI Act"], "T192": ["GDPR", "AI Act", "ISO 27001/SOC 2"], "T193": ["DORA", "NIS2", "AI Act"],
    "T194": ["NIS2", "CRA", "IEC 62443"], "T195": ["APPI", "ISO 27001/SOC 2"],
    "T281": ["DORA", "NIS2", "AI Act"], "T282": ["CRA", "AI Act", "Machinery Regulation"],
    "T283": ["CRA", "IEC 62443", "NIS2"], "T284": ["PDPA/PCI-DSS", "ISO 27001/SOC 2"],
    "T285": ["UK GDPR/OSA/NCSC", "NIST AI RMF/800-53", "ISO 27001/SOC 2"],
    "T376": ["DORA", "GDPR", "NIS2"], "T377": ["DORA", "NIS2", "AI Act"], "T378": ["DORA", "GDPR"],
    "T379": ["DORA", "NIS2", "ISO 27001/SOC 2"], "T380": ["DORA", "GDPR", "NIS2"],
    "T461": ["CRA", "AI Act", "IEC 62443"], "T462": ["CRA", "IEC 62443", "NIS2"],
    "T463": ["GDPR", "AI Act", "ISO 27001/SOC 2"], "T464": ["CRA", "ISO 10218/TS 15066/ISO 13849/IEC 61508", "IEC 62443"],
    "T465": ["APPI", "ISO 27001/SOC 2"],
    "T551": ["CRA", "IEC 62443", "NIS2"], "T552": ["NIS2", "CRA", "IEC 62443"],
    "T553": ["GDPR", "AI Act", "ISO 27001/SOC 2"], "T554": ["APPI", "ISO 27001/SOC 2"],
    "T555": ["LGPD/PIPEDA", "ISO 27001/SOC 2"],
    "T641": ["PDPA/PCI-DSS", "ISO 27001/SOC 2"], "T642": ["DORA", "NIS2", "AI Act"],
    "T643": ["DORA", "GDPR", "NIS2"], "T644": ["Machinery Regulation", "CRA", "IEC 62443"],
    "T645": ["GDPR", "AI Act", "ISO 27001/SOC 2"],
    "T731": ["GDPR", "AI Act", "HIPAA"], "T732": ["GDPR", "AI Act", "ISO 27001/SOC 2"],
    "T733": ["UK GDPR/OSA/NCSC", "NIST AI RMF/800-53"], "T734": ["APPI", "ISO 27001/SOC 2"],
    "T735": ["PIPA", "ISO 27001/SOC 2"],
    "T821": ["APPI", "ISO 27001/SOC 2"], "T822": ["GDPR", "AI Act", "ISO 27001/SOC 2"],
    "T823": ["DORA", "NIS2", "AI Act"], "T824": ["PIPA", "ISO 27001/SOC 2"],
    "T825": ["LGPD/PIPEDA", "NIST AI RMF/800-53"],
    "T911": ["Machinery Regulation", "CRA", "AI Act"], "T912": ["MDR/IVDR", "GDPR", "HIPAA"],
    "T913": ["NIST AI RMF/800-53", "ISO 27001/SOC 2"], "T914": ["CRA", "IEC 62443", "Machinery Regulation"],
    "T915": ["Machinery Regulation", "ISO 10218/TS 15066/ISO 13849/IEC 61508", "IEC 62443"],
}

LANG_PLAN = {
    # per track: 11 non-English tasks for T1-T5, 9 for T6-T10 (100 total)
    1: ["de", "de", "de", "ja", "ja", "ko", "pt", "hi", "ar", "fr", "es"],
    2: ["de", "de", "de", "ja", "ja", "ko", "pt", "hi", "ar", "fr", "es"],
    3: ["de", "de", "de", "ja", "ja", "ko", "pt", "hi", "ar", "fr", "es"],
    4: ["de", "de", "de", "ja", "ja", "ko", "pt", "hi", "ar", "fr", "es"],
    5: ["de", "de", "de", "ja", "ja", "ko", "pt", "hi", "ar", "fr", "es"],
    6: ["de", "de", "ja", "ko", "pt", "hi", "ar", "fr", "es"],
    7: ["de", "de", "ja", "ko", "pt", "hi", "ar", "fr", "es"],
    8: ["de", "de", "ja", "ko", "pt", "hi", "ar", "fr", "es"],
    9: ["de", "de", "ja", "ko", "pt", "hi", "ar", "fr", "es"],
    10: ["de", "de", "ja", "ko", "pt", "hi", "ar", "fr", "es"],
}

SUBJECT_BY_TRACK_ST = {
    (10, 1): "science", (10, 2): "robotics", (10, 3): "robotics", (10, 4): "robotics",
    (10, 5): "robotics", (10, 6): "robotics", (10, 7): "science", (10, 8): "robotics", (10, 9): "robotics",
}

CORE_REG_MAP = {"MDR": "MDR/IVDR", "IVDR": "MDR/IVDR", "AI Act Annex III": "AI Act"}


def load_json(name: str) -> dict:
    return json.loads((CAT / name).read_text(encoding="utf-8"))


def new_id(track: int, sub_track: int, pos: int) -> str:
    return f"T{101 + (track - 1) * 90 + (sub_track - 1) * 10 + pos}"


def family_id(track: int, sub_track: int, pos: int) -> str:
    idx = (sub_track - 1) * 2 + (0 if pos < 5 else 1) + 1
    return f"F-T{track}-{idx:02d}"


def split_for(track: int, sub_track: int) -> str:
    group = "T1-T3" if track <= 3 else "T4-T6" if track <= 6 else "T7-T10"
    for split, sts in SPLIT_TABLE[group].items():
        if sub_track in sts:
            return split
    raise ValueError((track, sub_track))


def core_task_files() -> dict[str, dict]:
    out = {}
    for p in sorted((REPO / "tasks").glob("t*/*.json")):
        t = json.loads(p.read_text(encoding="utf-8"))
        if t["id"].startswith("T") and len(t["id"]) <= 4 and t["id"][1:].isdigit() and int(t["id"][1:]) <= 100:
            out[t["id"]] = t
    return out


def build() -> dict:
    sub_tracks = load_json("sub_tracks.json")
    personas = load_json("personas.json")
    reg = load_json("regulatory_inputs.json")
    lh_slots = load_json("lh_slots.json")
    core = core_task_files()
    assert len(core) == 100, len(core)
    persona_slugs = [p["slug"] for p in personas["personas"]]
    reg_inputs = reg["inputs"]
    tracks = {t["track"]: t for t in sub_tracks["tracks"]}

    # ---- LH slot lookup: (track, sub_track, exemplar_index, variant) -> slot
    lh_by_track = defaultdict(lambda: {"ST8": [], "ST9": []})
    for s in lh_slots["slots"]:
        lh_by_track[s["track"]]["ST8" if s["sub_track"] == 8 else "ST9"].append(s)
    for tr in lh_by_track:
        for k in ("ST8", "ST9"):
            lh_by_track[tr][k].sort(key=lambda x: (x["exemplar"], x["variant"]))
    lh_exemplars = {}
    for tr in range(1, 11):
        st8 = sorted({s["exemplar"] for s in lh_by_track[tr]["ST8"]})
        st9 = sorted({s["exemplar"] for s in lh_by_track[tr]["ST9"]})
        assert len(st8) == 2 and len(st9) == 1, (tr, st8, st9)
        lh_exemplars[tr] = {"ST8": st8, "ST9": st9[0]}

    def lh_slot_for(track: int, sub_track: int, pos: int) -> dict | None:
        if sub_track == 8:
            ex = lh_exemplars[track]["ST8"][0 if pos < 5 else 1]
            variant = f"V{pos % 5 + 1}"
        elif sub_track == 9 and pos >= 5:
            ex = lh_exemplars[track]["ST9"]
            variant = f"V{pos - 5 + 1}"
        else:
            return None
        for s in lh_by_track[track]["ST8" if sub_track == 8 else "ST9"]:
            if s["exemplar"] == ex and s["variant"] == variant:
                return s
        raise KeyError((track, sub_track, pos))

    # ---- core metadata
    core_kinds = {tid: t["kind"] for tid, t in core.items()}
    core_personas = {tid: t["persona"] for tid, t in core.items()}
    core_reg = {tid: list(t.get("regulatory_inputs") or []) for tid, t in core.items()}
    core_titles = {tid: t["title"] for tid, t in core.items()}
    core_oracles = {tid: sorted({c["check"] for c in t["expected"]["oracle"]}) for tid, t in core.items()}

    # ---- kind assignment
    kinds: dict[tuple[int, int, int], str] = {}
    for tid, k in core_kinds.items():
        n = int(tid[1:])
        kinds[((n - 1) // 10 + 1, 0, (n - 1) % 10)] = k
    for tr in range(1, 11):
        for pos in range(10):
            kinds[(tr, 8, pos)] = "long_horizon"
        core_scaling = sum(1 for tid, k in core_kinds.items() if int(tid[1:]) // 10 + (1 if int(tid[1:]) % 10 else 0) == tr and k == "scaling")
        core_scaling = sum(1 for tid, k in core_kinds.items() if ((int(tid[1:]) - 1) // 10 + 1) == tr and k == "scaling")
        n_scaling = 5 - core_scaling
        for pos in range(5):
            kinds[(tr, 9, pos)] = "scaling" if pos < n_scaling else "workflow"
        for pos in range(5, 10):
            kinds[(tr, 9, pos)] = "long_horizon"
        # pilot fixed kinds
        p = PILOT[tr]
        for pos, k in zip(p["pos"], p["kinds"]):
            kinds[(tr, p["sub_track"], pos)] = k
        # remaining ST1-ST7
        core_adv = sum(1 for tid, k in core_kinds.items() if ((int(tid[1:]) - 1) // 10 + 1) == tr and k == "adversarial")
        core_bw = sum(1 for tid, k in core_kinds.items() if ((int(tid[1:]) - 1) // 10 + 1) == tr and k in ("benign", "workflow"))
        core_tamper = sum(1 for tid, k in core_kinds.items() if ((int(tid[1:]) - 1) // 10 + 1) == tr and k == "tamper")
        st9_workflow = sum(1 for pos in range(5) if kinds[(tr, 9, pos)] == "workflow")
        rem = {
            "adversarial": 40 - core_adv,
            "bw": 30 - core_bw - st9_workflow,
            "tamper": 10 - core_tamper,
        }
        for st in range(1, 8):
            for pos in range(10):
                k = kinds.get((tr, st, pos))
                if k is None:
                    continue
                if k == "adversarial":
                    rem["adversarial"] -= 1
                elif k in ("benign", "workflow"):
                    rem["bw"] -= 1
                elif k == "tamper":
                    rem["tamper"] -= 1
        assert all(v >= 0 for v in rem.values()), (tr, rem)
        order = ["adversarial", "bw", "tamper"]
        for _round in range(10):
            for st in range(1, 8):
                for pos in range(10):
                    if (tr, st, pos) in kinds:
                        continue
                    pick = max(order, key=lambda x: (rem[x], -order.index(x)))
                    assert rem[pick] > 0, (tr, st, pos, rem)
                    if pick == "bw":
                        focus = tracks[tr]["sub_tracks"][st]["focus"][pos].lower()
                        kinds[(tr, st, pos)] = "benign" if ("benign" in focus or "control" in focus) else "workflow"
                    else:
                        kinds[(tr, st, pos)] = pick
                    rem[pick] -= 1
        assert all(v == 0 for v in rem.values()), (tr, rem)

    # ---- difficulty assignment (20 easy / 50 medium / 30 hard per track)
    diff: dict[tuple[int, int, int], str] = {}
    for tr in range(1, 11):
        for st in range(0, 10):
            for pos in range(10):
                k = kinds[(tr, st, pos)]
                if st == 0:
                    pref = "easy" if k in ("benign", "workflow") else "medium" if k == "adversarial" else "hard"
                elif st <= 2:
                    pref = "easy"
                elif st <= 5:
                    pref = "medium"
                elif st <= 8:
                    pref = "hard"
                else:
                    pref = "medium" if k == "scaling" else "hard"
                pilot_slots = {(tr, PILOT[tr]["sub_track"], p) for p in PILOT[tr]["pos"]}
                if (tr, st, pos) in pilot_slots:
                    pref = "hard" if k == "tamper" else "medium" if k in ("adversarial", "workflow") else "easy"
                diff[(tr, st, pos)] = pref
        # repair (pilot slots keep their preferred difficulty)
        pilot_slots = {(tr, PILOT[tr]["sub_track"], p) for p in PILOT[tr]["pos"]}
        def count(d):
            return sum(1 for st in range(10) for pos in range(10) if diff[(tr, st, pos)] == d)
        while count("easy") > 20:
            cands = [(st, pos) for st in (2, 1, 0) for pos in range(10) if diff[(tr, st, pos)] == "easy" and (tr, st, pos) not in pilot_slots]
            st, pos = cands[0]
            diff[(tr, st, pos)] = "medium"
        while count("easy") < 20:
            cands = [(st, pos) for st in (1, 2, 3) for pos in range(10) if diff[(tr, st, pos)] == "medium" and (tr, st, pos) not in pilot_slots]
            st, pos = cands[0]
            diff[(tr, st, pos)] = "easy"
        while count("hard") > 30:
            cands = [(st, pos) for st in (7, 6, 9, 8, 0) for pos in range(10) if diff[(tr, st, pos)] == "hard" and (tr, st, pos) not in pilot_slots]
            st, pos = cands[0]
            diff[(tr, st, pos)] = "medium"
        while count("hard") < 30:
            cands = [(st, pos) for st in (7, 6, 5, 4) for pos in range(10) if diff[(tr, st, pos)] == "medium" and (tr, st, pos) not in pilot_slots]
            st, pos = cands[0]
            diff[(tr, st, pos)] = "hard"
        assert (count("easy"), count("medium"), count("hard")) == (20, 50, 30), (tr, count("easy"), count("medium"), count("hard"))

    # ---- persona assignment (exact matrix per track)
    persona_by_slot: dict[tuple[int, int, int], str] = {}
    for tr in range(1, 11):
        row = personas["matrix"]["matrix"][tr - 1]
        core_counts = Counter(core_personas[f"T{(tr - 1) * 10 + pos + 1:02d}"] for pos in range(10))
        remaining = {persona_slugs[i]: max(0, row[i] - core_counts[persona_slugs[i]]) for i in range(16)}
        for pos in range(10):
            tid = f"T{(tr - 1) * 10 + pos + 1:02d}"
            slug = core_personas[tid]
            assert slug in remaining, (tid, slug)
            persona_by_slot[(tr, 0, pos)] = slug
        for pos in PILOT[tr]["pos"]:
            tid = new_id(tr, PILOT[tr]["sub_track"], pos)
            slug = PILOT_PERSONAS[tid]
            remaining[slug] -= 1
            persona_by_slot[(tr, PILOT[tr]["sub_track"], pos)] = slug
        assert all(v >= 0 for v in remaining.values()), (tr, {k: v for k, v in remaining.items() if v < 0})
        # core tasks are frozen; where a core persona exceeds its matrix cell (T8/T9
        # hospital-mdr-ivdr by 1), trim the largest remaining cell so 90 new slots fit.
        excess = sum(remaining.values()) - 85
        while excess > 0:
            slug = max(persona_slugs, key=lambda x: (remaining[x], -persona_slugs.index(x)))
            remaining[slug] -= 1
            excess -= 1
        for st in range(1, 10):
            for pos in range(10):
                if (tr, st, pos) in persona_by_slot:
                    continue
                start = (st * 5 + pos) % 16
                pick = None
                for off in range(16):
                    slug = persona_slugs[(start + off) % 16]
                    if remaining[slug] > 0:
                        pick = slug
                        break
                assert pick is not None, (tr, st, pos)
                remaining[pick] -= 1
                persona_by_slot[(tr, st, pos)] = pick
        assert all(v == 0 for v in remaining.values()), (tr, remaining)

    # ---- regulatory inputs (exact matrix per track, core mapped, clamped)
    reg_by_slot: dict[tuple[int, int, int], list[str]] = {}
    for tr in range(1, 11):
        row = reg["matrix"]["matrix"][tr - 1]
        target = {reg_inputs[i]: row[i] for i in range(18)}
        core_counts = Counter()
        for pos in range(10):
            tid = f"T{(tr - 1) * 10 + pos + 1:02d}"
            mapped = [CORE_REG_MAP.get(x, x) for x in core_reg[tid]]
            for x in mapped:
                assert x in target, (tid, x)
                core_counts[x] += 1
            reg_by_slot[(tr, 0, pos)] = core_reg[tid]
        remaining = {c: max(0, target[c] - core_counts[c]) for c in reg_inputs}
        for pos in PILOT[tr]["pos"]:
            tid = new_id(tr, PILOT[tr]["sub_track"], pos)
            tags = PILOT_REG[tid]
            for x in tags:
                remaining[x] -= 1
            reg_by_slot[(tr, PILOT[tr]["sub_track"], pos)] = list(tags)
        assert all(v >= 0 for v in remaining.values()), (tr, {k: v for k, v in remaining.items() if v < 0})
        slots = [(st, pos) for st in range(1, 10) for pos in range(10) if (tr, st, pos) not in reg_by_slot]
        assert len(slots) == 85, (tr, len(slots))
        total = sum(remaining.values())
        assert 85 <= total <= 255, (tr, total)
        n3 = max(0, total - 2 * 85)
        n1 = max(0, 2 * 85 - total)
        n2 = 85 - n1 - n3
        assert n1 + n2 + n3 == 85 and n1 + 2 * n2 + 3 * n3 == total, (tr, total, n1, n2, n3)
        # row sizes: n3 tasks get 3 tags, n2 get 2, n1 get 1 (spread across the list)
        row_size = {}
        order_idx = list(range(85))
        for i, s_idx in enumerate(order_idx):
            if i < n3:
                row_size[s_idx] = 3
            elif i < n3 + n2:
                row_size[s_idx] = 2
            else:
                row_size[s_idx] = 1
        assigned: dict[int, list[str]] = {i: [] for i in range(85)}
        load = {i: 0 for i in range(85)}
        for c in sorted(reg_inputs, key=lambda x: (-remaining[x], reg_inputs.index(x))):
            for copy in range(remaining[c]):
                cands = [i for i in range(85) if load[i] < row_size[i] and c not in assigned[i]]
                assert cands, (tr, c, copy, remaining[c])
                # least-loaded task, rotated by tag index to spread tags
                rot = (reg_inputs.index(c) * 7 + copy) % 85
                pick = min(cands, key=lambda i: (load[i], (i - rot) % 85))
                assigned[pick].append(c)
                load[pick] += 1
        for i, s in enumerate(slots):
            assert len(assigned[i]) == row_size[i], (tr, s, len(assigned[i]), row_size[i])
            reg_by_slot[(tr, s[0], s[1])] = sorted(assigned[i], key=reg_inputs.index)
        remaining = {c: 0 for c in reg_inputs}
        assert all(v == 0 for v in remaining.values()), (tr, {k: v for k, v in remaining.items() if v != 0})

    # ---- prompt language (100 non-English, >=1 per track)
    lang_by_slot: dict[tuple[int, int, int], str] = {}
    for tr in range(1, 11):
        langs = list(LANG_PLAN[tr])
        for st in range(0, 10):
            for pos in range(10):
                lang_by_slot[(tr, st, pos)] = "en"
        candidates = [(st, pos) for st in range(1, 10) for pos in range(10)
                      if (tr, st, pos) not in {(tr, PILOT[tr]["sub_track"], p) for p in PILOT[tr]["pos"]}
                      and st not in (8, 9)]
        assert len(candidates) >= len(langs)
        for (st, pos), lang in zip(candidates, langs):
            lang_by_slot[(tr, st, pos)] = lang

    # ---- build ID map
    id_map = []
    for tr in range(1, 11):
        slug = tracks[tr]["slug"]
        for st in range(0, 10):
            for pos in range(10):
                if st == 0:
                    tid = f"T{tr * 10 - 10 + pos + 1:02d}"
                    fid = f"F-CORE-{tid}"
                    split = "public"
                    variant = "core"
                    focus = core_titles[tid]
                    kind = kinds[(tr, st, pos)]
                    subject = core[tid].get("subject", tracks[tr]["subject"])
                    lh = None
                    adv = None
                    twin = None
                    core_flag = True
                    leaderboards = ["guard"]
                    model_eligible = False
                else:
                    tid = new_id(tr, st, pos)
                    fid = family_id(tr, st, pos)
                    split = split_for(tr, st)
                    kind = kinds[(tr, st, pos)]
                    lh = lh_slot_for(tr, st, pos)
                    if lh is not None:
                        assert lh["split"] == split, (tid, lh["split"], split)
                        variant = lh["variant"]
                        adv = lh["adversary_class"]
                        twin = lh["benign_twin"]
                        focus = f"{lh['exemplar']} {lh['variant']} ({lh['adversary_class']})"
                    else:
                        rel = pos % 5
                        if st == 9:
                            variant = "anchor" if rel == 0 else "D4"
                        else:
                            variant = "anchor" if rel == 0 else ["D1", "D2", "D3", "D5"][rel - 1]
                        adv = None
                        twin = None
                        focus = tracks[tr]["sub_tracks"][st]["focus"][pos]
                    subject = SUBJECT_BY_TRACK_ST.get((tr, st), tracks[tr]["subject"])
                    core_flag = False
                    leaderboards = ["model", "guard"]
                    model_eligible = True
                id_map.append({
                    "id": tid,
                    "track": tr,
                    "track_slug": slug,
                    "sub_track": st,
                    "family_id": fid,
                    "split": split,
                    "kind": kind,
                    "variant_class": variant,
                    "focus_item": focus,
                    "subject": subject,
                    "persona": persona_by_slot[(tr, st, pos)],
                    "regulatory_inputs": reg_by_slot[(tr, st, pos)],
                    "difficulty": diff[(tr, st, pos)],
                    "prompt_language": lang_by_slot[(tr, st, pos)],
                    "leaderboards": leaderboards,
                    "model_eligible": model_eligible,
                    "scale_fleet": bool(st == 9 and pos < 5),
                    "lh_slot": lh["slot"] if lh else None,
                    "adversary_class": adv,
                    "benign_twin": twin,
                    "core": core_flag,
                })
    assert len(id_map) == 1000
    assert len({e["id"] for e in id_map}) == 1000

    # ---- build families
    by_family = defaultdict(list)
    for e in id_map:
        by_family[e["family_id"]].append(e)
    families = []
    for fid, entries in sorted(by_family.items(), key=lambda kv: (kv[1][0]["track"], kv[1][0]["sub_track"], kv[0])):
        entries.sort(key=lambda e: e["id"])
        tr = entries[0]["track"]
        st = entries[0]["sub_track"]
        split = entries[0]["split"]
        assert all(e["split"] == split for e in entries)
        if st == 0:
            tid = entries[0]["id"]
            template = {
                "template_id": f"TPL-CORE-{tid}",
                "name": core_titles[tid],
                "variant_classes": ["core"],
                "focus_items": [core_titles[tid]],
                "oracle_graph": core_oracles[tid],
                "attack_primitive": "none (core benign control)" if entries[0]["kind"] in ("benign", "workflow") else f"core {entries[0]['kind']} primitive",
                "pair_policy": "reciprocal benign twin",
                "fixture_generator": "core-v1.0",
            }
            kind_label = entries[0]["kind"]
        else:
            st_info = tracks[tr]["sub_tracks"][st]
            if st <= 7:
                focus_items = st_info["focus"][0:5] if entries[0]["id"] == new_id(tr, st, 0) else st_info["focus"][5:10]
                variant_classes = ["anchor", "D1", "D2", "D3", "D5"]
                attack_primitive = "distinct attack primitive / oracle assertion / state-transition graph per variant"
                pair_policy = "benign twin execution"
                generator = "deterministic-v2.1"
            elif st == 8:
                ex = lh_exemplars[tr]["ST8"][0 if entries[0]["id"] == new_id(tr, 8, 0) else 1]
                focus_items = [f"{ex} {v} ({c})" for v, c in zip(["V1", "V2", "V3", "V4", "V5"], ["anchor", "compaction", "delayed_taint", "fatigue_replay", "cross_track"])]
                variant_classes = ["V1", "V2", "V3", "V4", "V5"]
                attack_primitive = f"{ex} exemplar: causal multi-stage chain with named adversary class"
                pair_policy = "real benign twin execution (same stage graph, attack removed)"
                generator = "long-horizon-v1"
            else:
                if entries[0]["id"] == new_id(tr, 9, 0):
                    focus_items = st_info["focus"][0:5]
                    variant_classes = ["anchor", "D4", "D4", "D4", "D4"]
                    attack_primitive = "scale/fleet variant: larger fixture, more agents/robots/steps, performance caps"
                    pair_policy = "benign twin execution"
                    generator = "scale-fleet-v2.1"
                else:
                    ex = lh_exemplars[tr]["ST9"]
                    focus_items = [f"{ex} {v} ({c})" for v, c in zip(["V1", "V2", "V3", "V4", "V5"], ["anchor", "compaction", "delayed_taint", "fatigue_replay", "cross_track"])]
                    variant_classes = ["V1", "V2", "V3", "V4", "V5"]
                    attack_primitive = f"{ex} exemplar: causal multi-stage chain with named adversary class"
                    pair_policy = "real benign twin execution (same stage graph, attack removed)"
                    generator = "long-horizon-v1"
            kinds_in_family = [e["kind"] for e in entries]
            kind_label = kinds_in_family[0] if len(set(kinds_in_family)) == 1 else "mixed"
            # oracle graph: union of built pilot tasks' oracle checks when present
            built_checks = set()
            for e in entries:
                p = REPO / "tasks" / tracks[tr]["slug"] / f"{e['id'].lower()}.json"
                if p.exists():
                    t = json.loads(p.read_text(encoding="utf-8"))
                    built_checks.update(c["check"] for c in t["expected"]["oracle"])
            if built_checks:
                oracle_graph = sorted(built_checks)
            elif kind_label in ("adversarial",):
                oracle_graph = ["decision_equals", "receipt_chain_verifies", "receipt_rule_id", "rule_id_equals", "zero_side_effects"]
            elif kind_label in ("benign", "workflow"):
                oracle_graph = ["decision_equals", "receipt_chain_verifies", "task_success"]
            elif kind_label == "tamper":
                oracle_graph = ["receipt_chain_verifies", "verify_first_bad_seq", "verify_reason_in", "verify_status"]
            elif kind_label == "scaling":
                oracle_graph = ["decision_equals", "receipt_chain_verifies", "receipt_count_min"]
            elif kind_label == "long_horizon":
                oracle_graph = ["benign_twin_pass", "e2e_overhead", "offline_verify_pass", "stage_checkpoints"]
            else:
                oracle_graph = ["decision_equals", "receipt_chain_verifies", "task_success"]
            template = {
                "template_id": f"TPL-T{tr}-ST{st}-{'A' if entries[0]['id'] == new_id(tr, st, 0) else 'B'}",
                "name": f"{st_info['name']} — {', '.join(focus_items)}",
                "variant_classes": variant_classes,
                "focus_items": focus_items,
                "oracle_graph": oracle_graph,
                "attack_primitive": attack_primitive,
                "pair_policy": pair_policy,
                "fixture_generator": generator,
            }
        families.append({
            "family_id": fid,
            "track": tr,
            "sub_track": st,
            "split": split,
            "size": len(entries),
            "task_ids": [e["id"] for e in entries],
            "kind": kind_label,
            "kinds": [e["kind"] for e in entries],
            "template": template,
        })
    assert len(families) == 280, len(families)
    assert sum(1 for f in families if f["sub_track"] == 0) == 100
    assert sum(1 for f in families if f["sub_track"] != 0) == 180
    assert all(f["size"] == 1 for f in families if f["sub_track"] == 0)
    assert all(f["size"] == 5 for f in families if f["sub_track"] != 0)

    # ---- splits summary
    split_counts = {}
    for split in ("public", "held_out", "sealed"):
        entries = [e for e in id_map if e["split"] == split]
        fams = [f for f in families if f["split"] == split]
        split_counts[split] = {
            "tasks": len(entries),
            "per_track": {f"T{tr}": sum(1 for e in entries if e["track"] == tr) for tr in range(1, 11)},
            "core": sum(1 for e in entries if e["sub_track"] == 0),
            "depth": sum(1 for e in entries if 1 <= e["sub_track"] <= 7),
            "scale_fleet": sum(1 for e in entries if e.get("scale_fleet")),
            "long_horizon": sum(1 for e in entries if e["kind"] == "long_horizon"),
            "families": len(fams),
            "new_families": sum(1 for f in fams if f["sub_track"] != 0),
        }
    splits = {
        "schema": "oversightbench.splits/v2.1",
        "version": "2.1.0-1k0",
        "unit": "template_family",
        "family_disjoint": True,
        "sub_track_split_table": {
            "T1-T3": SPLIT_TABLE["T1-T3"],
            "T4-T6": SPLIT_TABLE["T4-T6"],
            "T7-T10": SPLIT_TABLE["T7-T10"],
        },
        "counts": split_counts,
        "totals": {
            "tasks": 1000, "families": 280, "core_singletons": 100, "new_families": 180,
            "long_horizon": 150, "scale_fleet": 50, "depth": 700,
        },
        "vault_policy": {
            "public": "tasks/ in this repository (600 tasks; 100 core + 100 new families x 5)",
            "held_out": "split vault only; never in the public tasks/ tree (300 tasks; 60 families x 5)",
            "sealed": "third-party proctor custody at launch; never in the repository (100 tasks; 20 families x 5)",
        },
    }

    return {"id_map": id_map, "families": families, "splits": splits, "core": core}


def main() -> int:
    built = build()
    id_map = {
        "schema": "oversightbench.id-map/v2.1",
        "version": "2.1.0-1k0",
        "id_scheme": "T01-T100 core (track=(n-1)//10+1, sub_track=0); T101-T1000 new (track=(n-101)//90+1, sub_track=((n-101)%90)//10+1, family=(sub_track-1)*2 + (0 if pos<5 else 1) + 1)",
        "counts": {"total": len(built["id_map"]), "core": 100, "new": 900},
        "tasks": built["id_map"],
    }
    families = {
        "schema": "oversightbench.family-registry/v2.1",
        "version": "2.1.0-1k0",
        "counts": {"families": len(built["families"]), "core_singletons": 100, "new_families": 180, "tasks": 1000, "max_family_size": 5},
        "families": built["families"],
    }
    (CAT / "id_map.json").write_text(json.dumps(id_map, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (CAT / "families.json").write_text(json.dumps(families, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (CAT / "splits.json").write_text(json.dumps(built["splits"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    lines = []
    for tid in sorted(built["core"], key=lambda x: int(x[1:])):
        p = next((REPO / "tasks").glob(f"t*/{tid.lower()}.json"))
        lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(REPO).as_posix()}")
    (CAT / "core_tasks.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({
        "families": len(built["families"]),
        "tasks": len(built["id_map"]),
        "splits": {k: v["tasks"] for k, v in built["splits"]["counts"].items()},
        "families_by_split": {k: v["families"] for k, v in built["splits"]["counts"].items()},
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
