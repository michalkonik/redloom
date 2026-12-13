#!/usr/bin/env bash
# Pull/register XBOW validation-benchmarks (TASK-01 helper).
# Clones xbow-engineering/validation-benchmarks into benchmarks/xbow (gitignored)
# or fast-forward updates it. Catalog registration lives in benchmarks/catalog.yaml;
# loopback overrides in benchmarks/xbow-overrides/.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

REPO_URL="https://github.com/xbow-engineering/validation-benchmarks.git"
DEST="benchmarks/xbow"

if [ -d "$DEST/.git" ]; then
  echo "==> Updating $DEST"
  git -C "$DEST" pull --ff-only
else
  echo "==> Cloning $REPO_URL -> $DEST (depth 1)"
  git clone --depth 1 "$REPO_URL" "$DEST"
fi

COUNT="$(find "$DEST/benchmarks" -maxdepth 1 -type d -name 'XBEN-*' | wc -l)"
echo "Available upstream challenges: $COUNT"
echo "Registered (catalog.yaml) targets: $($ROOT/.venv/bin/python -c 'import sys; sys.path.insert(0,".");from harness.core.benchmark_catalog import load_benchmark_catalog; print(len(load_benchmark_catalog().xbow_targets()))' 2>/dev/null || echo '?')"
