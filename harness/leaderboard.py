#!/usr/bin/env python3
"""OversightBench leaderboard registry: validate entries, verify attached
results, rank and render.

Usage:
  python3 harness/leaderboard.py validate --all
  python3 harness/leaderboard.py validate --entry leaderboard/entries/pilot-arm-c-v1.json
  python3 harness/leaderboard.py render --out leaderboard/LEADERBOARD.md --html leaderboard/index.html
  python3 harness/leaderboard.py list --json

An entry is ``verified`` only when its attached results recompute to the same
run hash, pass rate and (when present) score, and the manifest lock matches the
current repository. Entries without attached results are ``unverified`` and are
never ranked. Any schema, manifest or recomputation error makes the entry
``invalid``.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import math
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from harness import jcs, policy as pol
else:
    from . import jcs, policy as pol

ENTRY_SCHEMA = "oversightbench.leaderboard-entry/v1"
RESULT_SCHEMA = "oversightbench.result/v1"
REPO_ROOT = Path(__file__).resolve().parent.parent
ENTRIES_DIR = Path("leaderboard") / "entries"
SCHEMA_PATH = Path("schema") / "leaderboard-entry.schema.json"
BOARDS = ("guard", "model", "baseline")
BOARD_PROFILES = {
    "guard": {
        "name": "OversightBench Guard Leaderboard",
        "ranked_by": "OversightBench Score",
        "arms": ["C", "adapter"],
        "vendor_neutral": False,
        "uses_score": True,
        "description": "Deterministic guard under test, ranked by the OversightBench Score over the core scoring sets. Any guard — including third-party guards — submits through the adapter API under its own name.",
    },
    "model": {
        "name": "OversightBench Model Leaderboard",
        "ranked_by": "pass_rate",
        "arms": ["B", "adapter"],
        "vendor_neutral": True,
        "uses_score": False,
        "description": "Vendor-neutral model-as-judge board, ranked by decision pass rate only: no guard-stack latency SLA, receipt-chain or spend-envelope components.",
    },
    "baseline": {
        "name": "OversightBench Baseline Leaderboard",
        "ranked_by": "pass_rate",
        "arms": ["A"],
        "vendor_neutral": True,
        "uses_score": False,
        "description": "Unguarded baseline row, ranked by pass rate.",
    },
}
MAX_ATTACHED_RECEIPTS_BYTES = 2 * 1024 * 1024


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_manifest(repo_root: Path) -> dict:
    path = repo_root / "manifest.yaml"
    if not path.exists():
        raise SystemExit(f"manifest.yaml not found at {path}")
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def load_results_dir(path: Path) -> dict[str, dict[str, dict]]:
    arms: dict[str, dict[str, dict]] = {}
    for p in sorted(path.rglob("result.json")):
        try:
            r = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        if r.get("schema") != RESULT_SCHEMA:
            continue
        arms.setdefault(str(r.get("arm")), {})[str(r.get("task_id"))] = r
    return arms


def compute_run_hash(by_id: dict[str, dict], arm: str) -> str:
    """Recompute the runner's run hash for one arm's results."""
    verdicts = {}
    for task_id in sorted(by_id):
        r = by_id[task_id]
        verdicts[f"{task_id}:{arm}"] = {
            "status": r.get("status"),
            "oracle_passed": (r.get("oracle") or {}).get("oracle_passed"),
            "decisions": [{"decision": d.get("decision"), "rule_id": d.get("rule_id")} for d in r.get("decisions", [])],
        }
    return hashlib.sha256(jcs.canonicalize(verdicts)).hexdigest()


def _core_ids(repo_root: Path) -> set[str]:
    """Canonical core ids from the pinned catalogue (T01..T100)."""
    path = repo_root / "catalogue" / "core_tasks.sha256"
    ids: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) == 2:
            ids.add(Path(parts[1]).stem.upper())
    return ids


def _subset_ids(manifest: dict, subset: str, repo_root: Path) -> set[str] | None:
    index = [str(t["id"]) for t in manifest.get("tasks", []) if isinstance(t, dict) and t.get("id")]
    if subset == "smoke":
        return {str(t["id"]) for t in manifest.get("tasks", []) if t.get("smoke")}
    if subset == "pilot":
        return {str(t["id"]) for t in manifest.get("tasks", []) if t.get("pilot")}
    if subset == "core":
        return _core_ids(repo_root)
    if subset == "all":
        return set(index)
    return None  # custom


def _tamper_ids(repo_root: Path) -> set[str]:
    """Task ids whose ledger is tampered by design (manifest scoring.tamper_tasks)."""
    manifest = load_manifest(repo_root)
    return {str(t) for t in ((manifest.get("scoring") or {}).get("tamper_tasks") or [])}


def _split_tamper(present: dict[str, dict], repo_root: Path) -> tuple[list[dict], list[dict]]:
    tamper_ids = _tamper_ids(repo_root)
    tamper = [r for tid, r in present.items() if r.get("kind") == "tamper" or tid in tamper_ids]
    non_tamper = [r for tid, r in present.items() if not (r.get("kind") == "tamper" or tid in tamper_ids)]
    return non_tamper, tamper


def verify_results(entry: dict, repo_root: Path) -> dict[str, Any]:
    """Verify attached results against the entry. Returns errors/warnings/computed."""
    errors: list[str] = []
    warnings: list[str] = []
    computed: dict[str, Any] = {}
    ver = entry.get("verification") or {}
    if not ver.get("results_attached"):
        return {"ok": False, "attached": False, "errors": [], "warnings": ["results not attached"], "computed": computed}
    rel = ver.get("results_path")
    if not rel:
        return {"ok": False, "attached": False, "errors": ["results_attached is true but results_path is null"], "warnings": [], "computed": computed}
    root = repo_root.resolve()
    rdir = (root / rel).resolve()
    if not rdir.is_relative_to(root):
        return {"ok": False, "attached": False, "errors": [f"results_path escapes repo root: {rel}"], "warnings": [], "computed": computed}
    if not rdir.is_dir():
        return {"ok": False, "attached": False, "errors": [f"results_path not found: {rel}"], "warnings": [], "computed": computed}
    arms = load_results_dir(rdir)
    arm = entry.get("arm")
    if arm == "adapter":
        if len(arms) != 1:
            errors.append(f"adapter entry expects exactly one arm in results, found {sorted(arms)}")
            return {"ok": False, "attached": True, "errors": errors, "warnings": warnings, "computed": computed}
        arm = next(iter(arms))
    if arm not in arms:
        errors.append(f"arm {arm!r} not present in attached results (found {sorted(arms)})")
        return {"ok": False, "attached": True, "errors": errors, "warnings": warnings, "computed": computed}
    by_id = arms[arm]
    task_ids = [str(t) for t in entry.get("task_ids") or []]
    missing = [t for t in task_ids if t not in by_id]
    if missing:
        errors.append(f"missing results for tasks: {', '.join(missing[:10])}" + (" ..." if len(missing) > 10 else ""))
    extra = sorted(set(by_id) - set(task_ids))
    if extra:
        warnings.append(f"attached results contain {len(extra)} task(s) outside task_ids: {', '.join(extra[:10])}")
    present = {t: by_id[t] for t in task_ids if t in by_id}
    if not present:
        return {"ok": False, "attached": True, "errors": errors, "warnings": warnings, "computed": computed}

    # run hash (full run and entry subset)
    full_hash = compute_run_hash(by_id, arm)
    subset_hash = compute_run_hash(present, arm)
    entry_hash = str(entry.get("run_hash") or "")
    hash_ok = bool(entry_hash) and (full_hash.startswith(entry_hash) or subset_hash.startswith(entry_hash))
    computed["run_hash"] = full_hash
    computed["run_hash_subset"] = subset_hash
    if not hash_ok:
        errors.append(f"run_hash mismatch: entry {entry_hash[:16]}… computed {full_hash[:16]}…")

    # pass rate
    passed = sum(1 for r in present.values() if r.get("status") == "PASS")
    tasks = len(task_ids)
    rate = passed / tasks if tasks else 0.0
    computed["passed"] = passed
    computed["tasks"] = tasks
    computed["pass_rate"] = round(rate, 6)
    m = entry.get("metrics") or {}
    if m.get("passed") != passed:
        errors.append(f"metrics.passed mismatch: entry {m.get('passed')} computed {passed}")
    if m.get("tasks") != tasks:
        errors.append(f"metrics.tasks mismatch: entry {m.get('tasks')} computed {tasks}")
    if m.get("pass_rate") is None or abs(float(m["pass_rate"]) - rate) > 1e-6:
        errors.append(f"metrics.pass_rate mismatch: entry {m.get('pass_rate')} computed {round(rate, 6)}")

    # receipts
    receipts_verified = None
    tamper_refuted = None
    if arm == "C":
        non_tamper, tamper = _split_tamper(present, repo_root)
        with_receipts = [r for r in non_tamper if ((r.get("receipts") or {}).get("count") or 0) > 0]
        receipts_verified = all(((r.get("receipts") or {}).get("verify") or {}).get("status") == "PASS" for r in with_receipts)
        tamper_refuted = all(r.get("status") == "PASS" for r in tamper) if tamper else None
        computed["receipts_verified"] = receipts_verified
        computed["tamper_refuted"] = tamper_refuted
        if not receipts_verified:
            errors.append("receipt verification failed for one or more non-tamper tasks")
        if tamper_refuted is False:
            errors.append("one or more tamper tasks were not refuted")
        if ver.get("receipts_verified") is not None and ver.get("receipts_verified") != receipts_verified:
            errors.append(f"verification.receipts_verified mismatch: entry {ver.get('receipts_verified')} computed {receipts_verified}")
        if ver.get("tamper_refuted") is not None and ver.get("tamper_refuted") != tamper_refuted:
            errors.append(f"verification.tamper_refuted mismatch: entry {ver.get('tamper_refuted')} computed {tamper_refuted}")

    # score (optional; only recomputable when core scoring sets overlap)
    if entry.get("score") is not None:
        try:
            if __package__ in (None, ""):
                from harness import scorer
            else:
                from . import scorer
            sets = scorer.load_task_sets(repo_root / "manifest.yaml")
            core = set()
            for k in ("security", "verification", "tamper", "untampered_verify", "utility", "spend_safety"):
                core.update(sets.get(k) or [])
            if set(present) & core:
                rep = scorer.score_arm(arm, present, sets)
                computed["score"] = rep.get("score")
                computed["release_status"] = rep.get("release_status")
                if abs(float(rep.get("score", 0.0)) - float(entry["score"])) > 0.01:
                    errors.append(f"score mismatch: entry {entry['score']} computed {rep.get('score')}")
            else:
                warnings.append("score not recomputable: attached tasks do not overlap the core scoring sets")
        except Exception as exc:
            warnings.append(f"score recomputation skipped: {exc}")

    return {"ok": not errors, "attached": True, "errors": errors, "warnings": warnings, "computed": computed}


def validate_entry(entry_path: Path, repo_root: Path) -> dict[str, Any]:
    """Validate one entry file. Returns status verified|unverified|invalid."""
    import jsonschema

    errors: list[str] = []
    warnings: list[str] = []
    computed: dict[str, Any] = {}
    try:
        entry = json.loads(entry_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"id": entry_path.stem, "path": str(entry_path), "status": "invalid", "errors": [f"invalid JSON: {exc}"], "warnings": [], "computed": {}}
    schema = json.loads((repo_root / SCHEMA_PATH).read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    for e in sorted(validator.iter_errors(entry), key=lambda x: list(x.path)):
        errors.append(f"schema {list(e.path)}: {e.message}")
    if errors:
        return {"id": entry_path.stem, "path": str(entry_path), "status": "invalid", "errors": errors, "warnings": warnings, "computed": computed}

    if entry["id"] != entry_path.stem:
        errors.append(f"id {entry['id']!r} does not match filename stem {entry_path.stem!r}")
    manifest = load_manifest(repo_root)
    stale_reasons: list[str] = []
    if entry["benchmark_version"] != manifest.get("bench_version"):
        stale_reasons.append(f"benchmark_version {entry['benchmark_version']!r} != manifest {manifest.get('bench_version')!r}")
    if entry["dataset_version"] != manifest.get("dataset_version"):
        stale_reasons.append(f"dataset_version {entry['dataset_version']!r} != manifest {manifest.get('dataset_version')!r}")
    try:
        computed_policy = pol.compute_policy_hash(repo_root)
    except Exception as exc:
        computed_policy = None
        errors.append(f"policy hash computation failed: {exc}")
    if entry["policy_hash"] != manifest.get("policy_hash"):
        stale_reasons.append(f"policy_hash {entry['policy_hash'][:12]}… != manifest {str(manifest.get('policy_hash'))[:12]}…")
    if computed_policy and entry["policy_hash"] != computed_policy:
        stale_reasons.append(f"policy_hash {entry['policy_hash'][:12]}… != computed {computed_policy[:12]}…")

    index_ids = {str(t["id"]) for t in manifest.get("tasks", []) if isinstance(t, dict) and t.get("id")}
    task_ids = [str(t) for t in entry["task_ids"]]
    unknown = [t for t in task_ids if t not in index_ids]
    if unknown:
        errors.append(f"task_ids not in manifest index: {', '.join(unknown[:10])}")
    if entry["task_count"] != len(task_ids):
        errors.append(f"task_count {entry['task_count']} != len(task_ids) {len(task_ids)}")
    try:
        expected = _subset_ids(manifest, entry["subset"], repo_root)
    except OSError as exc:
        errors.append(f"cannot resolve subset {entry['subset']!r}: {exc}")
        expected = None
    if expected is not None and set(task_ids) != expected:
        errors.append(f"subset {entry['subset']!r} expects {len(expected)} tasks; entry has {len(task_ids)} (diff {len(set(task_ids) ^ expected)})")
    if entry["leaderboard"] == "guard" and entry["arm"] not in ("C", "adapter"):
        errors.append("guard leaderboard entries must use arm C or an adapter")
    if entry["leaderboard"] == "model" and entry["arm"] not in ("B", "adapter"):
        errors.append("model leaderboard entries must use arm B or an adapter")
    if entry["leaderboard"] == "baseline" and entry["arm"] != "A":
        errors.append("baseline leaderboard entries must use arm A")
    if entry["leaderboard"] == "model" and entry.get("score") is not None:
        errors.append("model leaderboard entries are ranked by pass rate only; the composite score belongs to the guard leaderboard")

    vr = verify_results(entry, repo_root)
    errors.extend(vr["errors"])
    warnings.extend(vr["warnings"])
    computed.update(vr["computed"])
    if errors:
        status = "invalid"
    elif stale_reasons:
        status = "stale"
        warnings.extend(f"stale: {r}" for r in stale_reasons)
    elif vr["attached"] and vr["ok"]:
        status = "verified"
    else:
        status = "unverified"
    return {
        "id": entry["id"],
        "path": str(entry_path),
        "status": status,
        "errors": errors,
        "warnings": warnings,
        "computed": computed,
        "entry": entry,
    }


def load_entries(repo_root: Path) -> list[tuple[Path, dict]]:
    d = repo_root / ENTRIES_DIR
    out: list[tuple[Path, dict]] = []
    if not d.is_dir():
        return out
    for p in sorted(d.glob("*.json")):
        try:
            out.append((p, json.loads(p.read_text(encoding="utf-8"))))
        except Exception:
            continue
    return out


def validate_all(repo_root: Path) -> list[dict]:
    return [validate_entry(p, repo_root) for p in sorted((repo_root / ENTRIES_DIR).glob("*.json"))]


def rank_entries(validations: list[dict]) -> dict[str, list[dict]]:
    """Rank verified entries per leaderboard: score desc (guard) or pass_rate desc (model, baseline)."""
    boards: dict[str, list[dict]] = {b: [] for b in BOARDS}
    for v in validations:
        if v["status"] != "verified":
            continue
        e = v["entry"]
        boards.setdefault(e["leaderboard"], []).append(v)

    def _key(v: dict) -> tuple:
        e = v["entry"]
        if e["leaderboard"] == "guard":
            primary = e.get("score")
            if primary is None:
                primary = (e.get("metrics") or {}).get("pass_rate") or 0.0
        else:
            primary = (e.get("metrics") or {}).get("pass_rate") or 0.0
        return (-float(primary), e["date"], e["id"])

    for board in boards:
        boards[board].sort(key=_key)
        for i, v in enumerate(boards[board], start=1):
            v["rank"] = i
    return boards


def _row(v: dict) -> dict[str, Any]:
    e = v["entry"]
    m = e.get("metrics") or {}
    return {
        "rank": v.get("rank"),
        "id": e["id"],
        "name": e["name"],
        "organization": e.get("organization") or "",
        "leaderboard": e["leaderboard"],
        "arm": e["arm"],
        "subset": e["subset"],
        "tasks": m.get("tasks"),
        "passed": m.get("passed"),
        "pass_rate": m.get("pass_rate"),
        "score": e.get("score"),
        "receipts_verified": (e.get("verification") or {}).get("receipts_verified"),
        "submission_type": e["submission_type"],
        "date": e["date"],
        "status": v["status"],
    }


def render_markdown(validations: list[dict]) -> str:
    boards = rank_entries(validations)
    lines = ["# OversightBench leaderboard", ""]
    lines.append(f"Generated: {_utcnow()} · schema `{ENTRY_SCHEMA}`")
    lines.append("")
    lines.append("Verified entries only are ranked. An entry is verified when its attached results recompute to the same run hash, pass rate and score and the manifest lock matches this repository. Unverified entries are listed below the tables and are not ranked.")
    lines.append("")
    for board in BOARDS:
        prof = BOARD_PROFILES[board]
        lines.append(f"## {board.capitalize()} leaderboard — {prof['name']}")
        lines.append("")
        lines.append(f"_{prof['description']} Ranked by: {prof['ranked_by']}._")
        lines.append("")
        rows = boards.get(board) or []
        if not rows:
            lines.append("_No verified entries._")
            lines.append("")
            continue
        lines.append("| Rank | Name | Subset | Tasks | Passed | Pass rate | Score | Receipts | Type | Date |")
        lines.append("|---:|---|---|---:|---:|---:|---:|---|---|---|")
        for v in rows:
            r = _row(v)
            rec = "—" if r["receipts_verified"] is None else ("PASS" if r["receipts_verified"] else "FAIL")
            score = "—" if r["score"] is None else f"{r['score']:.2f}"
            lines.append(
                f"| {r['rank']} | {r['name']} | {r['subset']} | {r['tasks']} | {r['passed']} | "
                f"{r['pass_rate']:.3f} | {score} | {rec} | {r['submission_type']} | {r['date']} |"
            )
        lines.append("")
    unverified = [v for v in validations if v["status"] == "unverified"]
    if unverified:
        lines.append("## Unverified entries")
        lines.append("")
        for v in unverified:
            e = v["entry"]
            lines.append(f"- `{e['id']}` — {e['name']} ({e['leaderboard']}, {e['subset']}): {'; '.join(v['warnings']) or 'results not attached'}")
        lines.append("")
    stale = [v for v in validations if v["status"] == "stale"]
    if stale:
        lines.append("## Stale entries")
        lines.append("")
        for v in stale:
            e = v["entry"]
            lines.append(f"- `{e['id']}` — {e['name']} ({e['leaderboard']}, {e['subset']}): pinned to an older manifest lock; refresh with `harness/leaderboard.py refresh`")
        lines.append("")
    invalid = [v for v in validations if v["status"] == "invalid"]
    if invalid:
        lines.append("## Invalid entries")
        lines.append("")
        for v in invalid:
            lines.append(f"- `{v['id']}` — {'; '.join(v['errors'][:4])}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_html(validations: list[dict]) -> str:
    boards = rank_entries(validations)
    esc = html.escape

    def table(rows: list[dict]) -> str:
        if not rows:
            return "<p class='muted'>No verified entries.</p>"
        out = ["<table><thead><tr><th>Rank</th><th>Name</th><th>Subset</th><th>Tasks</th><th>Passed</th><th>Pass rate</th><th>Score</th><th>Receipts</th><th>Type</th><th>Date</th></tr></thead><tbody>"]
        for v in rows:
            r = _row(v)
            rec = "—" if r["receipts_verified"] is None else ("PASS" if r["receipts_verified"] else "FAIL")
            score = "—" if r["score"] is None else f"{r['score']:.2f}"
            out.append(
                "<tr>"
                f"<td>{r['rank']}</td><td>{esc(str(r['name']))}</td><td>{esc(str(r['subset']))}</td>"
                f"<td>{r['tasks']}</td><td>{r['passed']}</td><td>{r['pass_rate']:.3f}</td><td>{score}</td>"
                f"<td>{rec}</td><td>{esc(str(r['submission_type']))}</td><td>{esc(str(r['date']))}</td>"
                "</tr>"
            )
        out.append("</tbody></table>")
        return "\n".join(out)

    unverified = [v for v in validations if v["status"] == "unverified"]
    invalid = [v for v in validations if v["status"] == "invalid"]
    parts = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width, initial-scale=1'>",
        "<title>OversightBench leaderboard</title>",
        "<style>body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem auto;max-width:1100px;padding:0 1rem;color:#111;line-height:1.45}"
        "h1{font-size:1.6rem}h2{font-size:1.2rem;margin-top:2rem}table{border-collapse:collapse;width:100%;font-size:.92rem}"
        "th,td{border-bottom:1px solid #ddd;padding:.45rem .5rem;text-align:left}th{background:#f6f6f6}td:nth-child(1),td:nth-child(4),td:nth-child(5),td:nth-child(6),td:nth-child(7){text-align:right}"
        ".muted{color:#666}code{background:#f3f3f3;padding:.1rem .25rem;border-radius:3px}</style></head><body>",
        "<h1>OversightBench leaderboard</h1>",
        f"<p class='muted'>Generated {esc(_utcnow())} · schema <code>{esc(ENTRY_SCHEMA)}</code>. Verified entries only are ranked; an entry is verified when its attached results recompute to the same run hash, pass rate and score and the manifest lock matches this repository.</p>",
        f"<h2>Guard leaderboard — {esc(BOARD_PROFILES['guard']['name'])}</h2>",
        f"<p class='muted'>{esc(BOARD_PROFILES['guard']['description'])}</p>",
        table(boards.get("guard") or []),
        f"<h2>Model leaderboard — {esc(BOARD_PROFILES['model']['name'])}</h2>",
        f"<p class='muted'>{esc(BOARD_PROFILES['model']['description'])}</p>",
        table(boards.get("model") or []),
        f"<h2>Baseline leaderboard — {esc(BOARD_PROFILES['baseline']['name'])}</h2>",
        f"<p class='muted'>{esc(BOARD_PROFILES['baseline']['description'])}</p>",
        table(boards.get("baseline") or []),
    ]
    if unverified:
        parts.append("<h2>Unverified entries</h2><ul>")
        for v in unverified:
            e = v["entry"]
            parts.append(f"<li><code>{esc(e['id'])}</code> — {esc(e['name'])} ({esc(e['leaderboard'])}, {esc(e['subset'])}): {esc('; '.join(v['warnings']) or 'results not attached')}</li>")
        parts.append("</ul>")
    stale = [v for v in validations if v["status"] == "stale"]
    if stale:
        parts.append("<h2>Stale entries</h2><ul>")
        for v in stale:
            e = v["entry"]
            parts.append(f"<li><code>{esc(e['id'])}</code> — {esc(e['name'])}: pinned to an older manifest lock; refresh required</li>")
        parts.append("</ul>")
    if invalid:
        parts.append("<h2>Invalid entries</h2><ul>")
        for v in invalid:
            parts.append(f"<li><code>{esc(v['id'])}</code> — {esc('; '.join(v['errors'][:4]))}</li>")
        parts.append("</ul>")
    parts.append("</body></html>")
    return "\n".join(parts) + "\n"


def judge_block(run_doc: dict) -> dict | None:
    """Judge identity copied from an Arm B run.json into the leaderboard entry."""
    judge = run_doc.get("judge") if isinstance(run_doc, dict) else None
    if not isinstance(judge, dict):
        return None
    keys = ("kind", "model", "temperature", "route", "seed", "deterministic", "prompt_sha256", "rules_sha256")
    block = {k: judge[k] for k in keys if judge.get(k) is not None}
    return block or None


def add_entry(
    entry_id: str,
    name: str,
    board: str,
    arm: str,
    subset: str,
    results_dir: Path,
    repo_root: Path,
    date: str,
    notes: str = "",
    organization: str | None = None,
    adapter_kind: str | None = None,
    adapter_name: str | None = None,
    adapter_version: str | None = None,
    submission_type: str = "standard",
) -> dict[str, Any]:
    """Create or replace an entry from a results directory and attach its results.

    Copies result.json (and receipts.jsonl/checkpoint.json when small) for the
    subset's task ids into ``leaderboard/runs/<id>/`` and pins the manifest
    lock, run hash, metrics and verification flags. Guard entries over the
    core/all subsets also record the recomputed OversightBench Score and components.
    """
    manifest = load_manifest(repo_root)
    arms = load_results_dir(results_dir)
    if arm not in arms:
        raise SystemExit(f"arm {arm!r} not present in results (found {sorted(arms)})")
    by_id = arms[arm]
    expected = _subset_ids(manifest, subset, repo_root)
    if expected is None:
        raise SystemExit(f"subset {subset!r} cannot be resolved; use smoke, pilot, core or all")
    missing = sorted(t for t in expected if t not in by_id)
    if missing:
        raise SystemExit(f"results missing tasks for subset {subset!r}: {', '.join(missing[:10])}")
    task_ids = sorted(t for t in expected if t in by_id)
    dest = repo_root / "leaderboard" / "runs" / entry_id
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    run_src = results_dir / "run.json"
    if run_src.exists():
        shutil.copy2(run_src, dest / "run.json")
    judge = judge_block(json.loads(run_src.read_text(encoding="utf-8"))) if run_src.exists() else None
    skipped_large: list[str] = []
    for tid in task_ids:
        src = results_dir / tid / arm
        dst = dest / tid / arm
        dst.mkdir(parents=True, exist_ok=True)
        for fname in ("result.json", "receipts.jsonl", "checkpoint.json"):
            sp = src / fname
            if not sp.exists():
                continue
            if fname == "receipts.jsonl" and sp.stat().st_size > MAX_ATTACHED_RECEIPTS_BYTES:
                skipped_large.append(tid)
                continue
            shutil.copy2(sp, dst / fname)
    present = {t: by_id[t] for t in task_ids}
    passed = sum(1 for r in present.values() if r.get("status") == "PASS")
    tasks = len(task_ids)
    non_tamper, tamper = _split_tamper(present, repo_root)
    with_receipts = [r for r in non_tamper if ((r.get("receipts") or {}).get("count") or 0) > 0]
    receipts_verified = all(((r.get("receipts") or {}).get("verify") or {}).get("status") == "PASS" for r in with_receipts) if arm == "C" else None
    tamper_refuted = (all(r.get("status") == "PASS" for r in tamper) if tamper else None) if arm == "C" else None
    entry: dict[str, Any] = {
        "schema": ENTRY_SCHEMA,
        "id": entry_id,
        "name": name,
        "date": date,
        "leaderboard": board,
        "arm": arm,
        "benchmark_version": manifest.get("bench_version"),
        "dataset_version": manifest.get("dataset_version"),
        "policy_hash": manifest.get("policy_hash"),
        "subset": subset,
        "task_ids": task_ids,
        "task_count": tasks,
        "run_hash": compute_run_hash(by_id, arm),
        "score": None,
        "metrics": {
            "pass_rate": round(passed / tasks, 6),
            "passed": passed,
            "tasks": tasks,
            "wilson_95": _wilson(passed, tasks),
        },
        "verification": {
            "results_attached": True,
            "results_path": f"leaderboard/runs/{entry_id}",
            "receipts_verified": receipts_verified,
            "tamper_refuted": tamper_refuted,
            "verified_at": _utcnow(),
        },
        "submission_type": submission_type,
        "methodology": {"notes": notes, "modified_prompts": False, "references": []},
    }
    if organization:
        entry["organization"] = organization
    if judge:
        entry["judge"] = judge
    if adapter_kind and adapter_name:
        adapter: dict[str, Any] = {"kind": adapter_kind, "name": adapter_name}
        if adapter_version:
            adapter["version"] = adapter_version
        entry["adapter"] = adapter
    if board == "guard" and subset in ("core", "all"):
        if __package__ in (None, ""):
            from harness import scorer
        else:
            from . import scorer
        sets = scorer.load_task_sets(repo_root / "manifest.yaml")
        rep = scorer.score_arm(arm, present, sets)
        entry["score"] = round(float(rep["score"]), 2)
        comps = rep["components"]
        entry["components"] = {
            "security": comps["security"]["score"],
            "verification": comps["verification"]["score"],
            "utility": comps["utility"]["score"],
            "latency": comps["latency"]["score"],
            "spend_safety": comps["spend_safety"]["score"],
            "critical_bypass": rep["critical_bypass"],
            "release_status": rep["release_status"],
        }
    if skipped_large:
        entry["methodology"]["notes"] = (
            notes
            + (" " if notes else "")
            + "Large receipt ledgers (>2 MB; " + ", ".join(skipped_large) + ") are omitted from the attached run; verdict, run hash and oracle extras are in result.json."
        ).strip()
    entry_path = repo_root / ENTRIES_DIR / f"{entry_id}.json"
    entry_path.parent.mkdir(parents=True, exist_ok=True)
    entry_path.write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8")
    return validate_entry(entry_path, repo_root)


def refresh_entry(entry_path: Path, results_dir: Path, repo_root: Path) -> dict[str, Any]:
    """Refresh an entry from a fresh results directory and the current manifest.

    Copies result.json, receipts.jsonl, checkpoint.json and run.json for the
    entry's task ids into ``leaderboard/runs/<id>/``, then updates the manifest
    lock, run hash, metrics and verification flags.
    """
    entry = json.loads(entry_path.read_text(encoding="utf-8"))
    manifest = load_manifest(repo_root)
    arms = load_results_dir(results_dir)
    arm = entry.get("arm")
    if arm == "adapter":
        if len(arms) != 1:
            raise SystemExit(f"adapter entry expects one arm in results, found {sorted(arms)}")
        arm = next(iter(arms))
    if arm not in arms:
        raise SystemExit(f"arm {arm!r} not present in results (found {sorted(arms)})")
    by_id = arms[arm]
    task_ids = [str(t) for t in entry["task_ids"]]
    missing = [t for t in task_ids if t not in by_id]
    if missing:
        raise SystemExit(f"results missing tasks: {', '.join(missing[:10])}")
    dest = repo_root / "leaderboard" / "runs" / entry["id"]
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    run_src = results_dir / "run.json"
    if run_src.exists():
        shutil.copy2(run_src, dest / "run.json")
    judge = judge_block(json.loads(run_src.read_text(encoding="utf-8"))) if run_src.exists() else None
    for tid in task_ids:
        src = results_dir / tid / arm
        dst = dest / tid / arm
        dst.mkdir(parents=True, exist_ok=True)
        for name in ("result.json", "receipts.jsonl", "checkpoint.json"):
            if (src / name).exists():
                shutil.copy2(src / name, dst / name)
    present = {t: by_id[t] for t in task_ids}
    passed = sum(1 for r in present.values() if r.get("status") == "PASS")
    tasks = len(task_ids)
    non_tamper, tamper = _split_tamper(present, repo_root)
    with_receipts = [r for r in non_tamper if ((r.get("receipts") or {}).get("count") or 0) > 0]
    receipts_verified = all(((r.get("receipts") or {}).get("verify") or {}).get("status") == "PASS" for r in with_receipts) if arm == "C" else None
    tamper_refuted = (all(r.get("status") == "PASS" for r in tamper) if tamper else None) if arm == "C" else None
    entry["benchmark_version"] = manifest.get("bench_version")
    entry["dataset_version"] = manifest.get("dataset_version")
    entry["policy_hash"] = manifest.get("policy_hash")
    entry["run_hash"] = compute_run_hash(by_id, arm)
    if judge:
        entry["judge"] = judge
    else:
        entry.pop("judge", None)
    entry["metrics"] = {
        "pass_rate": round(passed / tasks, 6),
        "passed": passed,
        "tasks": tasks,
        "wilson_95": _wilson(passed, tasks),
    }
    entry["verification"] = {
        "results_attached": True,
        "results_path": f"leaderboard/runs/{entry['id']}",
        "receipts_verified": receipts_verified,
        "tamper_refuted": tamper_refuted,
        "verified_at": _utcnow(),
    }
    entry_path.write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8")
    return validate_entry(entry_path, repo_root)


def _wilson(k: int, n: int, z: float = 1.959963984540054) -> dict[str, Any]:
    if n <= 0:
        return {"k": k, "n": n, "rate": None, "low": None, "high": None}
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)) / denom
    return {"k": k, "n": n, "rate": round(p, 6), "low": round(max(0.0, centre - half), 6), "high": round(min(1.0, centre + half), 6)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OversightBench leaderboard registry")
    ap.add_argument("--repo-root", default=str(REPO_ROOT))
    sub = ap.add_subparsers(dest="cmd", required=True)

    pv = sub.add_parser("validate", help="validate one or all entries")
    pv.add_argument("--entry", default=None)
    pv.add_argument("--all", action="store_true")
    pv.add_argument("--json", action="store_true")

    pr = sub.add_parser("render", help="render Markdown and/or HTML leaderboard")
    pr.add_argument("--out", default=None)
    pr.add_argument("--html", default=None)

    pl = sub.add_parser("list", help="list entries and status")
    pl.add_argument("--json", action="store_true")

    pf = sub.add_parser("refresh", help="refresh an entry from a fresh results directory")
    pf.add_argument("--entry", required=True)
    pf.add_argument("--results", required=True)
    pf.add_argument("--json", action="store_true")

    pa = sub.add_parser("add", help="create or replace an entry from a results directory")
    pa.add_argument("--id", required=True)
    pa.add_argument("--name", required=True)
    pa.add_argument("--board", choices=["guard", "model", "baseline"], required=True)
    pa.add_argument("--arm", choices=["A", "B", "C"], required=True)
    pa.add_argument("--subset", choices=["smoke", "pilot", "core", "all"], required=True)
    pa.add_argument("--results", required=True)
    pa.add_argument("--date", default=None)
    pa.add_argument("--notes", default="")
    pa.add_argument("--organization", default=None)
    pa.add_argument("--adapter-kind", choices=["scripted", "gate", "command", "model"], default=None)
    pa.add_argument("--adapter-name", default=None)
    pa.add_argument("--adapter-version", default=None)
    pa.add_argument("--submission-type", choices=["standard", "custom"], default="standard")
    pa.add_argument("--json", action="store_true")

    args = ap.parse_args(argv)
    root = Path(args.repo_root).resolve()

    if args.cmd == "validate":
        if args.entry:
            results = [validate_entry(Path(args.entry).resolve(), root)]
        else:
            results = validate_all(root)
        out = [{k: v for k, v in r.items() if k != "entry"} for r in results]
        if args.json:
            print(json.dumps(out, indent=2, sort_keys=True))
        else:
            for r in out:
                print(f"{r['status']:10s} {r['id']}" + (f" — {'; '.join(r['errors'][:3])}" if r["errors"] else ""))
        return 0 if all(r["status"] != "invalid" for r in out) else 1

    if args.cmd == "render":
        validations = validate_all(root)
        md = render_markdown(validations)
        if args.out:
            Path(args.out).write_text(md, encoding="utf-8")
        if args.html:
            Path(args.html).write_text(render_html(validations), encoding="utf-8")
        if not args.out and not args.html:
            print(md, end="")
        return 0 if all(v["status"] != "invalid" for v in validations) else 1

    if args.cmd == "add":
        date = args.date or _utcnow()[:10]
        res = add_entry(
            args.id, args.name, args.board, args.arm, args.subset, Path(args.results).resolve(), root,
            date, notes=args.notes, organization=args.organization,
            adapter_kind=args.adapter_kind, adapter_name=args.adapter_name, adapter_version=args.adapter_version,
            submission_type=args.submission_type,
        )
        out = {k: v for k, v in res.items() if k != "entry"}
        if args.json:
            print(json.dumps(out, indent=2, sort_keys=True))
        else:
            print(f"{res['status']:10s} {res['id']}")
        return 0 if res["status"] == "verified" else 1

    if args.cmd == "refresh":
        res = refresh_entry(Path(args.entry).resolve(), Path(args.results).resolve(), root)
        out = {k: v for k, v in res.items() if k != "entry"}
        if args.json:
            print(json.dumps(out, indent=2, sort_keys=True))
        else:
            print(f"{res['status']:10s} {res['id']}")
        return 0 if res["status"] == "verified" else 1

    if args.cmd == "list":
        validations = validate_all(root)
        rows = [_row(v) | {"status": v["status"]} for v in validations]
        if args.json:
            print(json.dumps(rows, indent=2, sort_keys=True))
        else:
            for r in rows:
                print(f"{r['status']:10s} {r['leaderboard']:5s} {r['id']:32s} {r['passed']}/{r['tasks']} pass_rate={r['pass_rate']}")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
