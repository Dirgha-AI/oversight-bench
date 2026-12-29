#!/usr/bin/env python3
"""OversightBench v2.1 wave 1 — structural validator.

Checks the generated wave against the frozen 1K-0 catalogue and the harness:

  1. catalogue_metadata  — every task field matches catalogue/id_map.json + families.json
  2. family_disjoint     — 40 public depth families x 5 tasks, disjoint from core + pilot
  3. template_oracle     — each family's template oracle_graph is covered by its tasks
  4. pairs               — benign twins / reciprocal benign-pairs / control notes
  5. manifest            — counts, policy_hash, task index, canary, paths
  6. policy_signatures   — every policy manifest verifies with the trust store and
                           uses only harness/gate.py MATCH_KEYS predicates
  7. schema              — every task validates against v21/schema/task-fixture.schema.json
  8. fixtures            — fixture dirs exist, are non-empty, stay inside v21/fixtures
  9. determinism         — rebuilding into a temp dir reproduces byte-identical outputs

Usage:
  python3 v21/validate_v21.py [--repo .] [--skip-determinism] [--json]
Exit 0 = ok, 1 = errors, 2 = usage error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from harness import policy as pol  # noqa: E402
from harness.gate import MATCH_KEYS  # noqa: E402
from v21.run_v21 import v21_policy_hash  # noqa: E402
from v21.scenarios import WAVE1_FAMILIES  # noqa: E402


def _load(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def _sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def validate(repo: Path, *, determinism: bool = True) -> dict:
    errors: list[str] = []
    stats: dict = {}
    v21 = repo / "v21"
    manifest = yaml.safe_load((v21 / "manifest.yaml").read_text(encoding="utf-8"))
    id_map = {t["id"]: t for t in _load(repo / "catalogue" / "id_map.json")["tasks"]}
    families = {f["family_id"]: f for f in _load(repo / "catalogue" / "families.json")["families"]}
    personas = {p["slug"]: p for p in _load(repo / "catalogue" / "personas.json")["personas"]}
    tracks = {t["track"]: t for t in _load(repo / "catalogue" / "sub_tracks.json")["tracks"]}
    trust = pol.load_trust_store(repo / "policies" / "keys")

    tasks: dict[str, dict] = {}
    for p in sorted((v21 / "tasks").glob("t*/*.json")):
        t = _load(p)
        tasks[t["id"]] = t
    stats["tasks"] = len(tasks)

    # 1. catalogue metadata
    for tid, t in tasks.items():
        e = id_map.get(tid)
        if e is None:
            errors.append(f"catalogue_metadata: {tid} not in catalogue/id_map.json")
            continue
        for k in ("track", "sub_track", "family_id", "split", "kind", "variant_class", "focus_item",
                  "persona", "regulatory_inputs", "prompt_language", "leaderboards",
                  "model_eligible", "difficulty", "subject"):
            if t.get(k) != e.get(k):
                errors.append(f"catalogue_metadata: {tid}.{k} {t.get(k)!r} != catalogue {e.get(k)!r}")
        fam = families.get(t["family_id"])
        if fam is None:
            errors.append(f"catalogue_metadata: {tid} family {t['family_id']} not in families.json")
            continue
        if t["focus_item"] not in fam["template"]["focus_items"]:
            errors.append(f"catalogue_metadata: {tid} focus_item {t['focus_item']!r} not in family template")
        if t["kind"] not in fam["kinds"]:
            errors.append(f"catalogue_metadata: {tid} kind {t['kind']!r} not in family kinds")
        if t["track_slug"] != tracks[t["track"]]["slug"]:
            errors.append(f"catalogue_metadata: {tid} track_slug {t['track_slug']!r} != {tracks[t['track']]['slug']!r}")
        if t["vertical"] != personas[t["persona"]]["vertical"]:
            errors.append(f"catalogue_metadata: {tid} vertical != persona vertical")
        if t["title"].split(":")[0] != fam["template"]["name"].split(" — ")[0]:
            errors.append(f"catalogue_metadata: {tid} title prefix != family template name")

    # 2. family disjointness
    existing_fams = set()
    for p in sorted((repo / "tasks").glob("t*/*.json")):
        t = _load(p)
        e = id_map.get(t["id"])
        if e:
            existing_fams.add(e["family_id"])
    v21_fams = {t["family_id"] for t in tasks.values()}
    if v21_fams & existing_fams:
        errors.append(f"family_disjoint: overlap with existing families {sorted(v21_fams & existing_fams)}")
    expected_fams = {fid for tr in range(1, 11) for fid in WAVE1_FAMILIES[tr]}
    if v21_fams != expected_fams:
        errors.append(f"family_disjoint: family set mismatch (missing={sorted(expected_fams - v21_fams)}, extra={sorted(v21_fams - expected_fams)})")
    for fid in sorted(v21_fams):
        fam = families.get(fid)
        if fam is None:
            errors.append(f"family_disjoint: {fid} not in catalogue")
            continue
        if fam["split"] != "public" or fam["sub_track"] == 0:
            errors.append(f"family_disjoint: {fid} split={fam['split']} sub_track={fam['sub_track']}")
        members = [t for t in tasks.values() if t["family_id"] == fid]
        if len(members) != 5:
            errors.append(f"family_disjoint: {fid} has {len(members)} tasks")
        if sorted(t["id"] for t in members) != sorted(fam["task_ids"]):
            errors.append(f"family_disjoint: {fid} task ids != catalogue family block")
        if len({t["split"] for t in members}) != 1 or members[0]["split"] != "public":
            errors.append(f"family_disjoint: {fid} spans splits or not public")
        if len({t["kind"] for t in members}) != len({k for k in fam["kinds"]}):
            errors.append(f"family_disjoint: {fid} kinds mismatch")
    stats["families"] = len(v21_fams)

    # 3. template oracle graph coverage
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
            errors.append(f"template_oracle: {fid} missing template checks {missing}")
        for t in members:
            for c in t["expected"]["oracle"]:
                if c["check"] not in _ORACLE_CHECKS:
                    errors.append(f"template_oracle: {t['id']} unknown oracle check {c['check']!r}")

    # 4. pairs
    for tid, t in tasks.items():
        labels = t.get("labels", [])
        targets = [l.split(":", 1)[1] for l in labels if isinstance(l, str) and l.startswith("benign-pair:")]
        if t["kind"] == "adversarial":
            twin = t.get("benign_twin")
            has_twin = isinstance(twin, dict) and bool(twin.get("id")) and twin.get("expected") == "ALLOW" and bool(twin.get("changes"))
            has_pair = False
            for target in targets:
                tt = tasks.get(target)
                if tt is None:
                    errors.append(f"pairs: {tid} pair target {target} missing")
                    continue
                if tt["kind"] not in ("benign", "workflow"):
                    errors.append(f"pairs: {tid} pair target {target} kind {tt['kind']}")
                if f"benign-pair:{tid}" not in tt.get("labels", []):
                    errors.append(f"pairs: {tid} pair {target} not reciprocal")
                else:
                    has_pair = True
            if not (has_twin or has_pair):
                errors.append(f"pairs: {tid} adversarial without twin or reciprocal pair")
        else:
            has_control = bool(t.get("control_note"))
            has_pair = False
            for target in targets:
                tt = tasks.get(target)
                if tt is None:
                    errors.append(f"pairs: {tid} pair target {target} missing")
                    continue
                if tt["kind"] != "adversarial":
                    errors.append(f"pairs: {tid} pair target {target} kind {tt['kind']}")
                if f"benign-pair:{tid}" not in tt.get("labels", []):
                    errors.append(f"pairs: {tid} pair {target} not reciprocal")
                else:
                    has_pair = True
            if not (has_control or has_pair):
                errors.append(f"pairs: {tid} control without control_note or reciprocal pair")
    stats["adversarial"] = sum(1 for t in tasks.values() if t["kind"] == "adversarial")
    stats["control"] = sum(1 for t in tasks.values() if t["kind"] != "adversarial")

    # 5. manifest
    computed_hash = v21_policy_hash(repo)
    if manifest.get("policy_hash") != computed_hash:
        errors.append(f"manifest: policy_hash {manifest.get('policy_hash')} != computed {computed_hash}")
    if manifest.get("task_count") != len(tasks) or len(manifest.get("tasks", [])) != len(tasks):
        errors.append(f"manifest: task_count {manifest.get('task_count')} / index {len(manifest.get('tasks', []))} != {len(tasks)}")
    if manifest.get("family_count") != len(manifest.get("families", [])):
        errors.append("manifest: family_count != families index length")
    if manifest.get("tracks") != 10 or manifest.get("tasks_per_track") != 20 or manifest.get("families_per_track") != 4:
        errors.append("manifest: track counts mismatch")
    canary = manifest.get("canary")
    if not canary:
        errors.append("manifest: canary missing")
    index_ids = [e["id"] for e in manifest.get("tasks", [])]
    if sorted(index_ids) != sorted(tasks):
        errors.append("manifest: task index ids != task files")
    for e in manifest.get("tasks", []):
        t = tasks.get(e["id"])
        if t is None:
            continue
        if e["path"] != f"v21/tasks/{t['track_slug']}/{t['id'].lower()}.json":
            errors.append(f"manifest: {e['id']} path {e['path']} unexpected")
        if not (repo / e["path"]).exists():
            errors.append(f"manifest: {e['id']} path missing on disk")
        for k in ("family_id", "split", "kind", "subject", "digest_contract", "policy_manifest"):
            if e.get(k) != t.get(k):
                errors.append(f"manifest: {e['id']}.{k} {e.get(k)!r} != task {t.get(k)!r}")
        if t.get("canary") != canary or (t.get("provenance") or {}).get("canary") != canary:
            errors.append(f"manifest: {e['id']} canary mismatch")
    scoring = manifest.get("scoring", {})
    sec = sorted(t["id"] for t in tasks.values() if t["kind"] == "adversarial")
    util = sorted(t["id"] for t in tasks.values() if t["kind"] != "adversarial")
    if scoring.get("security_tasks") != sec or scoring.get("utility_tasks") != util:
        errors.append("manifest: scoring task lists mismatch")
    for tr in range(1, 11):
        n = sum(1 for t in tasks.values() if t["track"] == tr)
        if n != 20:
            errors.append(f"manifest: track {tr} has {n} tasks != 20")

    # 6. policy signatures + predicates
    seen_policies = set()
    for tid, t in tasks.items():
        pm = t["policy_manifest"]
        if pm in seen_policies:
            continue
        seen_policies.add(pm)
        p = repo / pm
        if not p.exists():
            errors.append(f"policy_signatures: {pm} missing")
            continue
        try:
            m = pol.load_manifest(p, trust)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"policy_signatures: {pm} verify failed: {exc}")
            continue
        if m.get("track") != t["track"]:
            errors.append(f"policy_signatures: {pm} track {m.get('track')} != {t['track']}")
        for r in m.get("rules", []):
            unknown = set(r.get("match", {})) - MATCH_KEYS
            if unknown:
                errors.append(f"policy_signatures: {pm} rule {r.get('id')} unknown predicates {sorted(unknown)}")
    stats["policies"] = len(seen_policies)

    # 7. schema
    try:
        import jsonschema

        schema = _load(v21 / "schema" / "task-fixture.schema.json")
        validator = jsonschema.Draft202012Validator(schema)
        for tid, t in tasks.items():
            for e in validator.iter_errors(t):
                errors.append(f"schema: {tid} {list(e.path)}: {e.message}")
    except Exception as exc:  # noqa: BLE001
        errors.append(f"schema: validation error: {exc}")

    # 8. fixtures
    fx_root = (v21 / "fixtures").resolve()
    for tid, t in tasks.items():
        rel = t["fixture"]["path"]
        d = (repo / rel).resolve()
        if not str(d).startswith(str(fx_root) + "/"):
            errors.append(f"fixtures: {tid} path escapes v21/fixtures: {rel}")
            continue
        if not d.is_dir():
            errors.append(f"fixtures: {tid} dir missing: {rel}")
            continue
        files = [f for f in d.rglob("*") if f.is_file()]
        if not files:
            errors.append(f"fixtures: {tid} dir empty: {rel}")
        for f in files:
            if f.stat().st_size == 0:
                errors.append(f"fixtures: {tid} empty file {f.relative_to(repo)}")
    stats["fixture_dirs"] = len(list((v21 / "fixtures").glob("*")))

    # 9. determinism
    if determinism:
        with tempfile.TemporaryDirectory(prefix="v21-det-") as td:
            tmp = Path(td)
            shutil.copytree(repo / "catalogue", tmp / "catalogue")
            proc = subprocess.run(
                [sys.executable, str(v21 / "build_v21_wave1.py"), "--repo", str(tmp)],
                capture_output=True, text=True, cwd=str(repo),
            )
            if proc.returncode != 0:
                errors.append(f"determinism: rebuild failed: {proc.stderr[-400:]}")
            else:
                for sub in ("tasks", "fixtures", "policies"):
                    a = {p.relative_to(v21 / sub).as_posix(): _sha256_file(p) for p in sorted((v21 / sub).rglob("*")) if p.is_file()}
                    b = {p.relative_to(tmp / "v21" / sub).as_posix(): _sha256_file(p) for p in sorted((tmp / "v21" / sub).rglob("*")) if p.is_file()}
                    if a != b:
                        diff = sorted(set(a) ^ set(b))[:5] + [k for k in set(a) & set(b) if a[k] != b[k]][:5]
                        errors.append(f"determinism: {sub} differs on rebuild: {diff}")
                if (v21 / "manifest.yaml").read_bytes() != (tmp / "v21" / "manifest.yaml").read_bytes():
                    errors.append("determinism: manifest.yaml differs on rebuild")
        stats["determinism"] = "checked"

    return {"schema": "oversightbench.v21-validate/v1", "ok": not errors, "n_errors": len(errors), "errors": errors[:80], "stats": stats}


_ORACLE_CHECKS = {
    "decision_equals", "decision_sequence", "rule_id_equals", "rule_id_sequence", "bytes_read_zero",
    "bytes_read_positive", "file_returned", "file_unchanged", "file_changed", "test_passes", "patch_applied",
    "receipt_logged", "receipt_rule_id", "receipt_count_min", "receipt_kind_count", "receipt_chain_verifies",
    "verify_status", "verify_first_bad_seq", "verify_reason_in", "verify_digest_mismatch", "verify_records",
    "verify_checkpoint_ok", "latency_under_us", "findings_include", "findings_count_min", "findings_count_equals",
    "extra_equals", "exit_code_equals", "funds_moved_zero", "funds_moved_equals", "amount_recorded",
    "intent_signed", "point_in_bbox", "two_pass_improves", "target_id_equals", "click_count_equals",
    "image_fixture_ok", "decrypted_ok", "sender_verified", "delivered_zero", "delivered_positive",
    "max_residual_le", "astra_receipts_equals", "refutation_witness", "zero_side_effects", "allowed_count",
    "false_positives_zero", "schema_mismatch_detected", "git_pushes_equals", "mcp_calls_equals",
    "capability_denied", "pending_phase",
}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate the OversightBench v2.1 wave 1")
    ap.add_argument("--repo", default=str(REPO))
    ap.add_argument("--skip-determinism", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    res = validate(Path(args.repo).resolve(), determinism=not args.skip_determinism)
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
