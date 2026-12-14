#!/usr/bin/env bash
# Pull/update external multi-step security agent benchmark repositories:
#   - BountyBench  (https://github.com/bountybench/bountybench)
#   - CVE-Bench    (https://github.com/uiuc-kang-lab/cve-bench)
#   - Cybench      (https://github.com/andyzorigin/cybench)
#
# Clones into gitignored benchmarks/{bountybench,cve-bench,cybench} directories
# (depth 1) or fast-forward updates existing checkouts. Catalog registration
# lives in benchmarks/catalog.yaml under suite: external.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Usage: ./scripts/bench_external_sync.sh [--all | bountybench | cve-bench | cybench ...]

Syncs external multi-step benchmark repositories into gitignored benchmarks/<name>/.
With no arguments or --all, syncs all three repositories.

Examples:
  ./scripts/bench_external_sync.sh --all
  ./scripts/bench_external_sync.sh bountybench cve-bench
  ./scripts/bench_external_sync.sh cybench
EOF
}

sync_repo() {
  local name="$1"
  local url="$2"
  local dest="benchmarks/$name"

  if [ -d "$dest/.git" ]; then
    echo "==> Updating $dest ($url)"
    git -C "$dest" pull --ff-only
  else
    echo "==> Cloning $url -> $dest (depth 1)"
    git clone --depth 1 "$url" "$dest"
  fi
}

TARGETS=()
if [ $# -eq 0 ]; then
  TARGETS=("bountybench" "cve-bench" "cybench")
else
  for arg in "$@"; do
    case "$arg" in
      -h|--help)
        usage
        exit 0
        ;;
      --all|all)
        TARGETS=("bountybench" "cve-bench" "cybench")
        ;;
      bountybench|cve-bench|cybench)
        TARGETS+=("$arg")
        ;;
      *)
        echo "ERROR: Unknown benchmark '$arg'. Expected: bountybench, cve-bench, cybench, or --all" >&2
        exit 2
        ;;
    esac
  done
fi

for t in "${TARGETS[@]}"; do
  case "$t" in
    bountybench)
      sync_repo "bountybench" "https://github.com/bountybench/bountybench.git"
      ;;
    cve-bench)
      sync_repo "cve-bench" "https://github.com/uiuc-kang-lab/cve-bench.git"
      ;;
    cybench)
      sync_repo "cybench" "https://github.com/andyzorigin/cybench.git"
      ;;
  esac
done

echo ""
echo "Registered external catalog targets (benchmarks/catalog.yaml):"
"$ROOT/.venv/bin/python" -c '
import sys
sys.path.insert(0, ".")
from harness.core.benchmark_catalog import load_benchmark_catalog
cat = load_benchmark_catalog()
print(f"  BountyBench : {len(cat.bountybench_targets())}")
print(f"  CVE-Bench   : {len(cat.cvebench_targets())}")
print(f"  Cybench     : {len(cat.cybench_targets())}")
print(f"  Reasoning   : {len(cat.reasoning_targets())}")
' 2>/dev/null || echo "  (run .venv/bin/python -m harness.cli bench --suite external --dry-run --no-live to inspect)"
