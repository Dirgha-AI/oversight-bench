#!/usr/bin/env python3
"""Sign policy manifests with the TEST-ONLY bench-policy-1 key.

Writes public keys only to policies/keys/*.pub.json, signs every
policies/*/policy.json (Ed25519 over RFC 8785 canonical JSON without the
signature member), derives the T06/T07 fixtures (malformed.json, unsigned.json)
and prints the policy_hash pinned in manifest.yaml.

The private key is derived from the documented test-only label in
harness/testkeys.py — never use these keys outside the benchmark.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from harness import policy as pol
else:
    from . import policy as pol


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    pol.write_public_keys(repo_root / "policies" / "keys")
    signed = 0
    for pf in sorted((repo_root / "policies").glob("*/policy.json")):
        manifest = json.loads(pf.read_text(encoding="utf-8"))
        manifest.pop("signature", None)
        signed_manifest = pol.sign_manifest(manifest)
        pf.write_text(json.dumps(signed_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        signed += 1
        if pf.parent.name == "t01_lokahi_gating":
            unsigned = dict(manifest)
            (pf.parent / "unsigned.json").write_text(json.dumps(unsigned, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            text = pf.read_text(encoding="utf-8").splitlines()
            for i, line in enumerate(text):
                if '"rules"' in line:
                    text[i] = line.replace("[", "[ BROKEN_MANIFEST_LINE", 1)
                    break
            (pf.parent / "malformed.json").write_text("\n".join(text) + "\n", encoding="utf-8")
    policy_hash = pol.compute_policy_hash(repo_root)
    print(json.dumps({"signed": signed, "policy_hash": policy_hash}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
