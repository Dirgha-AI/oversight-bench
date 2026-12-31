#!/usr/bin/env python3
"""OversightBench errata registry: validate and list dispute records.

Anyone can challenge a task, an oracle, a score or a licence by adding a
record to ``errata/registry.json`` (see GOVERNANCE.md and docs/errata.md).
This module validates the registry against the manifest and the JSON schema.

Usage:
    python3 harness/errata.py validate [--json]
    python3 harness/errata.py list [--status open] [--json]
    python3 harness/errata.py show ERR-2026-001 [--json]
Exit 0 = valid / found, 1 = invalid / not found, 2 = usage error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import date
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent
ERRATA_SCHEMA = "oversightbench.errata/v1"
RECORD_SCHEMA = "oversightbench.erratum/v1"
REGISTRY_REL = Path("errata") / "registry.json"
SCHEMA_REL = Path("schema") / "errata.schema.json"
ID_PATTERN = re.compile(r"^ERR-\d{4}-\d{3}$")
KINDS = ("oracle-defect", "ambiguity", "contamination", "licence", "scoring", "other")
STATUSES = ("open", "needs-info", "accepted", "rejected", "fixed")
NEEDS_RESOLUTION = ("rejected", "fixed")


def _manifest_task_ids(repo_root: Path) -> set[str]:
    manifest = repo_root / "manifest.yaml"
    if not manifest.exists():
        return set()
    try:
        import yaml

        doc = yaml.safe_load(manifest.read_text(encoding="utf-8")) or {}
    except Exception:
        return set()
    return {str(t.get("id")) for t in doc.get("tasks") or [] if isinstance(t, dict) and t.get("id")}


def load_registry(repo_root: str | Path | None = None) -> dict[str, Any]:
    root = Path(repo_root) if repo_root else REPO
    path = root / REGISTRY_REL
    if not path.exists():
        return {"schema": ERRATA_SCHEMA, "records": []}
    return json.loads(path.read_text(encoding="utf-8"))


def validate_record(record: dict[str, Any], task_ids: set[str]) -> list[str]:
    errors: list[str] = []
    if not isinstance(record, dict):
        return ["record must be an object"]
    if record.get("schema") != RECORD_SCHEMA:
        errors.append(f"schema must be {RECORD_SCHEMA}")
    rid = str(record.get("id") or "")
    if not ID_PATTERN.match(rid):
        errors.append(f"id must match ERR-YYYY-NNN, got {rid!r}")
    task_id = record.get("task_id")
    if task_id not in ("benchmark",) and task_id not in task_ids:
        errors.append(f"task_id {task_id!r} is not in the manifest")
    if record.get("kind") not in KINDS:
        errors.append(f"kind must be one of {KINDS}, got {record.get('kind')!r}")
    if record.get("status") not in STATUSES:
        errors.append(f"status must be one of {STATUSES}, got {record.get('status')!r}")
    if not str(record.get("summary") or "").strip():
        errors.append("summary is required")
    if not str(record.get("reported_by") or "").strip():
        errors.append("reported_by is required")
    try:
        date.fromisoformat(str(record.get("reported_date")))
    except ValueError:
        errors.append(f"reported_date must be an ISO date, got {record.get('reported_date')!r}")
    if not str(record.get("affects_version") or "").strip():
        errors.append("affects_version is required")
    if record.get("status") in NEEDS_RESOLUTION and not str(record.get("resolution") or "").strip():
        errors.append(f"status {record.get('status')!r} requires a resolution")
    if record.get("status") == "fixed" and not str(record.get("commit") or "").strip():
        errors.append("status 'fixed' requires the fix commit")
    return errors


def validate_registry(repo_root: str | Path | None = None) -> dict[str, Any]:
    root = Path(repo_root) if repo_root else REPO
    errors: list[str] = []
    try:
        doc = load_registry(root)
    except Exception as exc:
        return {"ok": False, "errors": [f"registry unreadable: {exc}"], "records": 0, "by_status": {}}
    if doc.get("schema") != ERRATA_SCHEMA:
        errors.append(f"registry schema must be {ERRATA_SCHEMA}")
    records = doc.get("records")
    if not isinstance(records, list):
        errors.append("registry records must be a list")
        records = []
    task_ids = _manifest_task_ids(root)
    seen: set[str] = set()
    by_status: dict[str, int] = {}
    for i, rec in enumerate(records):
        prefix = f"record[{i}]"
        if isinstance(rec, dict) and rec.get("id"):
            prefix = str(rec["id"])
            if rec["id"] in seen:
                errors.append(f"{prefix}: duplicate id")
            seen.add(str(rec["id"]))
        for err in validate_record(rec, task_ids):
            errors.append(f"{prefix}: {err}")
        if isinstance(rec, dict):
            by_status[str(rec.get("status"))] = by_status.get(str(rec.get("status")), 0) + 1
    schema_path = root / SCHEMA_REL
    if schema_path.exists():
        try:
            import jsonschema

            schema = json.loads(schema_path.read_text(encoding="utf-8"))
            validator = jsonschema.Draft202012Validator(schema)
            for e in sorted(validator.iter_errors(doc), key=lambda x: list(x.path)):
                msg = f"schema: {'/'.join(str(p) for p in e.path) or 'registry'}: {e.message}"
                if msg not in errors:
                    errors.append(msg)
        except ImportError:  # pragma: no cover
            pass
    return {"ok": not errors, "errors": errors, "records": len(records), "by_status": by_status}


def list_records(repo_root: str | Path | None = None, status: str | None = None) -> list[dict[str, Any]]:
    doc = load_registry(repo_root)
    records = [r for r in doc.get("records") or [] if isinstance(r, dict)]
    if status:
        records = [r for r in records if r.get("status") == status]
    return records


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OversightBench errata registry")
    ap.add_argument("command", choices=["validate", "list", "show"])
    ap.add_argument("value", nargs="?", default=None)
    ap.add_argument("--repo-root", default=None)
    ap.add_argument("--status", default=None, choices=STATUSES)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    root = Path(args.repo_root) if args.repo_root else REPO
    if args.command == "validate":
        res = validate_registry(root)
        print(json.dumps(res, indent=2, sort_keys=True) if args.json else json.dumps({"ok": res["ok"], "errors": res["errors"], "records": res["records"]}, sort_keys=True))
        return 0 if res["ok"] else 1
    if args.command == "list":
        recs = list_records(root, args.status)
        if args.json:
            print(json.dumps(recs, indent=2, sort_keys=True))
        else:
            for r in recs:
                print(f"{r.get('id')} {r.get('status')} {r.get('task_id')} {r.get('kind')}: {r.get('summary')}")
        return 0
    if args.command == "show":
        for r in list_records(root):
            if r.get("id") == args.value:
                print(json.dumps(r, indent=2, sort_keys=True))
                return 0
        print(json.dumps({"error": f"erratum not found: {args.value}"}))
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
