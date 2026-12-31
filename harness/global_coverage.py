#!/usr/bin/env python3
"""OversightBench global coverage audit (personas, regulatory inputs, languages).

Verifies the "global and vertical-rooted" design claim on the frozen
catalogue:

1. 16 anonymised personas cover Germany/EU verticals plus the UK, Japan,
   South Korea, Singapore/APAC, Brazil, Canada, India and the US;
2. 18 regulatory inputs cover the EU/DE core, the global standards
   (NIST AI RMF/800-53, ISO 27001/SOC 2, ISO 10218/TS 15066/ISO 13849/IEC 61508,
   PCI-DSS) and the regional regimes (UK GDPR/OSA/NCSC, APPI, PIPA, LGPD/PIPEDA);
3. non-English prompt coverage: at least eight non-English languages, ten or
   more tasks each, spread across at least five tracks.

Usage:
    python3 harness/global_coverage.py [repo_root] [--json]
Exit 0 = all checks pass, 1 = gap found, 2 = usage error.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent
REGION_PERSONAS = {
    "Germany/EU Mittelstand": "de-mittelstand-machine-builder",
    "EU bank (DORA)": "eu-bank-dora",
    "EU hospital (MDR/IVDR)": "hospital-mdr-ivdr",
    "EU energy utility (NIS2)": "eu-energy-utility-nis2",
    "EU automotive Tier-1": "auto-tier1-cra-ai-act",
    "India (DPDP)": "india-dpdp-enterprise",
    "US (HIPAA)": "us-healthcare-hipaa",
    "EU public sector": "public-sector-agency",
    "Robotics OEM/fleet": "robotics-oem-fleet",
    "Global agent platform": "global-agent-platform",
    "UK financial services": "uk-financial-services",
    "Japan": "japan-enterprise",
    "South Korea": "south-korea-enterprise",
    "Singapore/APAC fintech": "singapore-apac-fintech",
    "Brazil": "brazil-enterprise",
    "Canada": "canada-enterprise",
}
REQUIRED_REGULATORY = [
    "CRA", "NIS2", "AI Act", "Machinery Regulation", "IEC 62443", "DORA", "MDR/IVDR", "GDPR",
    "HIPAA", "DPDP", "UK GDPR/OSA/NCSC", "APPI", "PIPA", "PDPA/PCI-DSS", "LGPD/PIPEDA",
    "ISO 10218/TS 15066/ISO 13849/IEC 61508", "NIST AI RMF/800-53", "ISO 27001/SOC 2",
]
REQUIRED_LANGUAGES = {"de": 10, "ja": 10, "ko": 10, "pt": 10, "hi": 10, "ar": 10, "fr": 10, "es": 10}
MIN_TRACKS_FOR_NON_ENGLISH = 5


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def coverage_audit(repo_root: str | Path | None = None) -> dict[str, Any]:
    root = Path(repo_root) if repo_root else REPO
    cat = root / "catalogue"
    personas = _load(cat / "personas.json")
    reg = _load(cat / "regulatory_inputs.json")
    id_map = _load(cat / "id_map.json")
    errors: list[str] = []

    plist = personas.get("personas") or []
    slugs = {str(p.get("slug")): p for p in plist}
    for region, slug in REGION_PERSONAS.items():
        if slug not in slugs:
            errors.append(f"persona missing for {region}: {slug}")
    ids = sorted(str(p.get("id")) for p in plist)
    if ids != sorted(f"P{i}" for i in range(1, 17)):
        errors.append(f"expected personas P1-P16, found {ids}")

    inputs = list(reg.get("inputs") or [])
    for name in REQUIRED_REGULATORY:
        if name not in inputs:
            errors.append(f"regulatory input missing: {name}")
    cols = list((reg.get("matrix") or {}).get("columns") or [])
    if cols != inputs:
        errors.append("regulatory matrix columns do not match the inputs list")
    for p in plist:
        for r in p.get("regulatory_inputs") or []:
            if r not in inputs:
                errors.append(f"persona {p.get('id')} cites unknown regulatory input {r!r}")

    tasks = id_map.get("tasks") or []
    lang_counts = Counter(str(t.get("prompt_language") or "en") for t in tasks)
    tracks_by_lang: dict[str, set[int]] = defaultdict(set)
    for t in tasks:
        lang = str(t.get("prompt_language") or "en")
        if lang != "en":
            tracks_by_lang[lang].add(int(t.get("track") or 0))
    for lang, minimum in REQUIRED_LANGUAGES.items():
        if lang_counts.get(lang, 0) < minimum:
            errors.append(f"prompt language {lang}: {lang_counts.get(lang, 0)} tasks < {minimum}")
    non_english_tracks = set().union(*tracks_by_lang.values()) if tracks_by_lang else set()
    if len(non_english_tracks) < MIN_TRACKS_FOR_NON_ENGLISH:
        errors.append(f"non-English tasks cover {len(non_english_tracks)} tracks < {MIN_TRACKS_FOR_NON_ENGLISH}")

    return {
        "ok": not errors,
        "errors": errors,
        "summary": {
            "personas": len(plist),
            "regions_covered": len([s for s in REGION_PERSONAS.values() if s in slugs]),
            "regulatory_inputs": len(inputs),
            "required_regulatory_present": sum(1 for r in REQUIRED_REGULATORY if r in inputs),
            "prompt_languages": dict(sorted(lang_counts.items())),
            "non_english_languages": len([k for k in lang_counts if k != "en"]),
            "non_english_tasks": sum(v for k, v in lang_counts.items() if k != "en"),
            "non_english_tracks": len(non_english_tracks),
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OversightBench global coverage audit")
    ap.add_argument("repo_root", nargs="?", default=str(REPO))
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    res = coverage_audit(args.repo_root)
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(json.dumps({"ok": res["ok"], "errors": res["errors"], "summary": res["summary"]}, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
