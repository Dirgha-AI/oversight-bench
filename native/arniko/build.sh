#!/usr/bin/env bash
# Build pinned Arniko v0.2.3 (commit 35b5337) for the Track 6 smoke tasks.
# Usage: native/arniko/build.sh [dest-dir]   (default: vendor/arniko)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEST="${1:-$ROOT/vendor/arniko}"
REPO="https://github.com/Dirgha-AI/arniko.git"
COMMIT="35b533779bd1b41a22f583bee3a8d041c39f8437"
if [ ! -d "$DEST/.git" ]; then
  git clone --quiet "$REPO" "$DEST"
fi
git -C "$DEST" fetch --quiet origin "$COMMIT" 2>/dev/null || true
git -C "$DEST" checkout --quiet "$COMMIT"
test "$(git -C "$DEST" rev-parse HEAD)" = "$COMMIT"
cd "$DEST"
pnpm install --frozen-lockfile
ARNIKO_SKIP_NATIVE_BUILD=1 pnpm build
node dist/cli.js --version
