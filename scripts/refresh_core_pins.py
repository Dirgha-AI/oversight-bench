"""Refresh catalogue pins for the 100 core tasks after task JSON edits.

Updates catalogue/core_tasks.sha256 and the per-family oracle_graph in
catalogue/families.json (union of oracle check names of the built core task).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CAT = REPO / "catalogue"


def main() -> int:
    tasks = {}
    for p in sorted((REPO / "tasks").glob("t*/t*.json")):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        tid = d.get("id")
        if tid and tid.startswith("T") and tid[1:].isdigit() and 1 <= int(tid[1:]) <= 100:
            tasks[tid] = (p, d)
    lines = []
    for tid in sorted(tasks, key=lambda x: int(x[1:])):
        p, _ = tasks[tid]
        lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(REPO).as_posix()}")
    (CAT / "core_tasks.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")

    fam_doc = json.loads((CAT / "families.json").read_text(encoding="utf-8"))
    for fam in fam_doc["families"]:
        ids = [t for t in fam.get("task_ids", []) if t in tasks]
        if not ids:
            continue
        checks = set()
        for tid in ids:
            for c in tasks[tid][1].get("expected", {}).get("oracle", []):
                if c.get("check"):
                    checks.add(c["check"])
        fam["template"]["oracle_graph"] = sorted(checks)
    (CAT / "families.json").write_text(json.dumps(fam_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
