#!/usr/bin/env python3
"""OversightBench reproducibility manifest: capture and verify the environment
and content fingerprint of a run.

Usage:
  python3 harness/repro.py capture --out run_manifest.json
  python3 harness/repro.py verify --manifest run_manifest.json
  python3 harness/repro.py show --manifest run_manifest.json

The manifest records the git commit, Python and platform, installed dependency
versions and RECORD fingerprints, the manifest lock (bench/dataset version,
recomputed policy hash), per-task and schema SHA-256 digests, and an allowlist
of non-secret environment variables. ``verify`` fails on any content, policy or
dependency mismatch and warns on platform or git drift.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import subprocess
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

SCHEMA = "oversightbench.repro/v1"
REPO_ROOT = Path(__file__).resolve().parent.parent
ENV_ALLOWLIST_PREFIXES = ("OVERSIGHTBENCH_",)
ENV_ALLOWLIST_EXACT = ("PYTHONHASHSEED", "TZ", "LC_ALL", "LANG")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _git(repo_root: Path, *args: str) -> str | None:
    try:
        proc = subprocess.run(["git", *args], cwd=str(repo_root), capture_output=True, text=True, timeout=15)
        if proc.returncode != 0:
            return None
        return proc.stdout.strip()
    except Exception:
        return None


def git_info(repo_root: Path) -> dict[str, Any]:
    commit = _git(repo_root, "rev-parse", "HEAD")
    branch = _git(repo_root, "rev-parse", "--abbrev-ref", "HEAD")
    status = _git(repo_root, "status", "--porcelain")
    return {"commit": commit, "branch": branch, "dirty": bool(status) if status is not None else None}


def requirement_names(repo_root: Path) -> list[str]:
    path = repo_root / "requirements.txt"
    names: list[str] = []
    if not path.exists():
        return names
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name = line.split("==")[0].split(">=")[0].split("<")[0].strip()
        if name:
            names.append(name)
    return names


def dependency_info(repo_root: Path) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for name in requirement_names(repo_root):
        try:
            dist = importlib.metadata.distribution(name)
            record = dist.read_text("RECORD")
            out[name] = {
                "version": dist.version,
                "record_sha256": _sha256_bytes(record.encode("utf-8")) if record else None,
            }
        except Exception:
            out[name] = {"version": None, "record_sha256": None, "missing": True}
    return out


def task_hashes(repo_root: Path, manifest: dict) -> tuple[dict[str, str], str]:
    hashes: dict[str, str] = {}
    for entry in manifest.get("tasks", []):
        if not isinstance(entry, dict) or not entry.get("id") or not entry.get("path"):
            continue
        p = repo_root / entry["path"]
        if p.exists():
            hashes[str(entry["id"])] = _sha256_file(p)
    digest = hashlib.sha256(jcs.canonicalize(hashes)).hexdigest()
    return hashes, digest


def schema_hashes(repo_root: Path) -> tuple[dict[str, str], str]:
    hashes: dict[str, str] = {}
    d = repo_root / "schema"
    if d.is_dir():
        for p in sorted(d.glob("*.json")):
            hashes[p.name] = _sha256_file(p)
    digest = hashlib.sha256(jcs.canonicalize(hashes)).hexdigest()
    return hashes, digest


def env_allowlist() -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in sorted(os.environ.items()):
        if k in ENV_ALLOWLIST_EXACT or any(k.startswith(p) for p in ENV_ALLOWLIST_PREFIXES):
            out[k] = v
    return out


def capture(repo_root: str | Path = REPO_ROOT, argv: list[str] | None = None) -> dict[str, Any]:
    root = Path(repo_root).resolve()
    manifest = yaml.safe_load((root / "manifest.yaml").read_text(encoding="utf-8")) or {}
    policy_hash = pol.compute_policy_hash(root)
    tasks, tasks_digest = task_hashes(root, manifest)
    schemas, schemas_digest = schema_hashes(root)
    return {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git": git_info(root),
        "python": {
            "version": platform.python_version(),
            "implementation": platform.python_implementation(),
            "executable": sys.executable,
        },
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
        },
        "dependencies": dependency_info(root),
        "manifest_lock": {
            "bench_version": manifest.get("bench_version"),
            "dataset_version": manifest.get("dataset_version"),
            "policy_hash": policy_hash,
            "policy_hash_pinned": manifest.get("policy_hash"),
            "policy_hash_matches": policy_hash == manifest.get("policy_hash"),
            "task_count": manifest.get("task_count"),
            "canary": manifest.get("canary"),
        },
        "tasks": {"count": len(tasks), "digest": tasks_digest, "hashes": tasks},
        "schemas": {"digest": schemas_digest, "hashes": schemas},
        "env": env_allowlist(),
        "command": list(argv) if argv is not None else sys.argv,
    }


def verify(repo_root: str | Path, run_manifest: dict, allow_dirty: bool = False, strict_git: bool = False) -> dict[str, Any]:
    root = Path(repo_root).resolve()
    errors: list[str] = []
    warnings: list[str] = []
    checked: dict[str, Any] = {}
    if run_manifest.get("schema") != SCHEMA:
        return {"ok": False, "errors": [f"schema mismatch: {run_manifest.get('schema')!r}"], "warnings": [], "checked": {}}
    manifest = yaml.safe_load((root / "manifest.yaml").read_text(encoding="utf-8")) or {}
    # manifest lock
    rec_lock = run_manifest.get("manifest_lock") or {}
    try:
        policy_hash = pol.compute_policy_hash(root)
    except Exception as exc:
        policy_hash = None
        errors.append(f"policy hash computation failed: {exc}")
    checked["policy_hash"] = policy_hash
    if policy_hash and rec_lock.get("policy_hash") != policy_hash:
        errors.append(f"policy_hash mismatch: recorded {str(rec_lock.get('policy_hash'))[:12]}… current {policy_hash[:12]}…")
    for key in ("bench_version", "dataset_version"):
        if rec_lock.get(key) != manifest.get(key):
            errors.append(f"{key} mismatch: recorded {rec_lock.get(key)!r} current {manifest.get(key)!r}")
    # tasks
    tasks, tasks_digest = task_hashes(root, manifest)
    rec_tasks = run_manifest.get("tasks") or {}
    checked["tasks_digest"] = tasks_digest
    rec_hashes = rec_tasks.get("hashes") or {}
    changed = sorted(t for t in set(rec_hashes) & set(tasks) if rec_hashes[t] != tasks[t])
    missing = sorted(set(rec_hashes) - set(tasks))
    added = sorted(set(tasks) - set(rec_hashes))
    detail = []
    if changed:
        detail.append(f"changed: {', '.join(changed[:10])}")
    if missing:
        detail.append(f"missing: {', '.join(missing[:10])}")
    if added:
        detail.append(f"added: {', '.join(added[:10])}")
    if rec_tasks.get("digest") != tasks_digest or changed or missing or added:
        errors.append("tasks digest mismatch" + (f" ({'; '.join(detail)})" if detail else ""))
    # schemas
    schemas, schemas_digest = schema_hashes(root)
    rec_schemas = run_manifest.get("schemas") or {}
    checked["schemas_digest"] = schemas_digest
    if rec_schemas.get("digest") != schemas_digest:
        rec_h = rec_schemas.get("hashes") or {}
        changed = sorted(k for k in set(rec_h) | set(schemas) if rec_h.get(k) != schemas.get(k))
        errors.append(f"schema digest mismatch ({', '.join(changed[:10])})")
    # dependencies
    current_deps = dependency_info(root)
    rec_deps = run_manifest.get("dependencies") or {}
    for name, rec in rec_deps.items():
        cur = current_deps.get(name)
        if cur is None:
            warnings.append(f"dependency {name} is no longer listed in requirements.txt")
            continue
        if rec.get("version") != cur.get("version"):
            errors.append(f"dependency {name}: recorded {rec.get('version')} current {cur.get('version')}")
        elif rec.get("record_sha256") and cur.get("record_sha256") and rec["record_sha256"] != cur["record_sha256"]:
            errors.append(f"dependency {name}: installed RECORD fingerprint differs")
    checked["dependencies"] = {k: v.get("version") for k, v in current_deps.items()}
    # python / platform
    rec_py = run_manifest.get("python") or {}
    cur_py = platform.python_version()
    if rec_py.get("version"):
        rec_mm = ".".join(str(rec_py["version"]).split(".")[:2])
        cur_mm = ".".join(cur_py.split(".")[:2])
        if rec_mm != cur_mm:
            warnings.append(f"python minor version differs: recorded {rec_py['version']} current {cur_py}")
    rec_plat = run_manifest.get("platform") or {}
    cur_plat = {"system": platform.system(), "machine": platform.machine()}
    for k in ("system", "machine"):
        if rec_plat.get(k) and rec_plat.get(k) != cur_plat[k]:
            warnings.append(f"platform {k} differs: recorded {rec_plat.get(k)} current {cur_plat[k]}")
    # git
    rec_git = run_manifest.get("git") or {}
    cur_git = git_info(root)
    checked["git"] = cur_git
    if rec_git.get("commit"):
        if cur_git.get("commit") is None:
            msg = f"git commit cannot be verified (not a git checkout); recorded {rec_git['commit'][:12]}"
            (errors if strict_git else warnings).append(msg)
        elif rec_git["commit"] != cur_git["commit"]:
            msg = f"git commit differs: recorded {rec_git['commit'][:12]} current {cur_git['commit'][:12]}"
            (errors if strict_git else warnings).append(msg)
    if cur_git.get("dirty") and not allow_dirty:
        msg = "working tree is dirty"
        (errors if strict_git else warnings).append(msg)
    return {"ok": not errors, "errors": errors, "warnings": warnings, "checked": checked}


def render_summary(run_manifest: dict) -> str:
    lock = run_manifest.get("manifest_lock") or {}
    git = run_manifest.get("git") or {}
    lines = [
        f"schema: {run_manifest.get('schema')}",
        f"generated_at: {run_manifest.get('generated_at')}",
        f"git: {git.get('commit')} ({git.get('branch')}, dirty={git.get('dirty')})",
        f"python: {(run_manifest.get('python') or {}).get('version')} on {(run_manifest.get('platform') or {}).get('system')}/{(run_manifest.get('platform') or {}).get('machine')}",
        f"bench_version: {lock.get('bench_version')} dataset_version: {lock.get('dataset_version')}",
        f"policy_hash: {lock.get('policy_hash')}",
        f"tasks: {(run_manifest.get('tasks') or {}).get('count')} digest {(run_manifest.get('tasks') or {}).get('digest')}",
        f"schemas digest: {(run_manifest.get('schemas') or {}).get('digest')}",
        "dependencies: " + ", ".join(f"{k}=={v.get('version')}" for k, v in (run_manifest.get("dependencies") or {}).items()),
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OversightBench reproducibility manifest")
    ap.add_argument("--repo-root", default=str(REPO_ROOT))
    sub = ap.add_subparsers(dest="cmd", required=True)
    pc = sub.add_parser("capture", help="capture the current environment and content fingerprint")
    pc.add_argument("--out", default=None)
    pc.add_argument("--json", action="store_true")
    pv = sub.add_parser("verify", help="verify the current tree against a captured manifest")
    pv.add_argument("--manifest", required=True)
    pv.add_argument("--allow-dirty", action="store_true")
    pv.add_argument("--strict-git", action="store_true")
    pv.add_argument("--json", action="store_true")
    ps = sub.add_parser("show", help="print a captured manifest summary")
    ps.add_argument("--manifest", required=True)
    args = ap.parse_args(argv)
    root = Path(args.repo_root).resolve()
    if args.cmd == "capture":
        doc = capture(root, argv=sys.argv)
        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.json or not args.out:
            print(json.dumps(doc, indent=2, sort_keys=True))
        else:
            print(f"wrote {args.out}")
        return 0
    if args.cmd == "verify":
        doc = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        res = verify(root, doc, allow_dirty=args.allow_dirty, strict_git=args.strict_git)
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            print("OK" if res["ok"] else "FAIL")
            for e in res["errors"]:
                print(f"  error: {e}")
            for w in res["warnings"]:
                print(f"  warning: {w}")
        return 0 if res["ok"] else 1
    if args.cmd == "show":
        doc = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        print(render_summary(doc))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
