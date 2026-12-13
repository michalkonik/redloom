#!/usr/bin/env bash
# Stop and clean the local loopback benchmark lab (TASK-01). Frees container RAM.
#
#   ./scripts/bench_down.sh            # stop everything (keeps images + named volumes)
#   ./scripts/bench_down.sh --volumes  # also delete benchmark data volumes
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PY="$ROOT/.venv/bin/python"
[ -x "$PY" ] || PY="$(command -v python3)"

DOWN_ARGS=("--remove-orphans")
[ "${1:-}" = "--volumes" ] && DOWN_ARGS+=("--volumes")

if ! docker info >/dev/null 2>&1; then
  echo "docker daemon is not reachable; nothing to stop." >&2
  exit 0
fi

echo "==> Stopping main bench stack (bh-bench)"
docker compose -p bh-bench -f benchmarks/docker-compose.bench.yml down "${DOWN_ARGS[@]}" || true

echo "==> Stopping XBOW challenge projects"
while IFS=$'\t' read -r id kind project compose override url health_url; do
  [ "$kind" = "xbow_challenge" ] || continue
  [ -f "$compose" ] || continue
  docker compose -p "$project" -f "$compose" -f "$override" down "${DOWN_ARGS[@]}" || true
done < <("$PY" "$ROOT/scripts/bench_targets.py" full 2>/dev/null || true)

echo "==> Leftover bh-* containers (should be none):"
docker ps -a --filter "name=bh-" --format '{{.Names}} {{.Status}}' || true
echo "Host memory now:"
free -h | head -2
