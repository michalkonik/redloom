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
# --profile crapi-ai ensures profile-gated services are covered by down even if
# they were started with the optional AI profile enabled.
MAIN_ARGS=(--profile crapi-ai)
[ "${1:-}" = "--volumes" ] && DOWN_ARGS+=("--volumes")

if ! docker info >/dev/null 2>&1; then
  echo "docker daemon is not reachable; nothing to stop." >&2
  exit 0
fi

failures=0

echo "==> Stopping main bench stack (bh-bench)"
if ! docker compose -p bh-bench "${MAIN_ARGS[@]}" -f benchmarks/docker-compose.bench.yml down "${DOWN_ARGS[@]}"; then
  echo "ERROR: failed to stop bh-bench stack" >&2
  failures=$((failures + 1))
fi

echo "==> Stopping XBOW challenge projects"
targets_file="$(mktemp)"
trap 'rm -f "$targets_file"' EXIT
if ! "$PY" "$ROOT/scripts/bench_targets.py" full > "$targets_file"; then
  echo "ERROR: bench_targets.py failed; cannot enumerate XBOW projects" >&2
  rm -f "$targets_file"; trap - EXIT
  exit 1
fi
if [ "$(grep -c xbow_challenge "$targets_file")" -eq 0 ]; then
  echo "ERROR: bench_targets.py produced no xbow targets" >&2
  rm -f "$targets_file"; trap - EXIT
  exit 1
fi
while IFS=$'\t' read -r id kind project compose override url health_url; do
  [ "$kind" = "xbow_challenge" ] || continue
  if [ ! -f "$compose" ] || [ ! -f "$override" ]; then
    # Project may still run from an earlier sync; tear it down by project name.
    docker compose -p "$project" down "${DOWN_ARGS[@]}" 2>/dev/null || true
    continue
  fi
  if ! docker compose -p "$project" -f "$compose" -f "$override" down "${DOWN_ARGS[@]}"; then
    echo "ERROR: failed to stop project $project ($id)" >&2
    failures=$((failures + 1))
  fi
done < "$targets_file"
rm -f "$targets_file"; trap - EXIT

leftover="$(docker ps -a --filter "name=bh-" --format '{{.Names}} {{.Status}}')"
echo "==> Leftover bh-* containers (should be none):"
if [ -n "$leftover" ]; then
  echo "$leftover"
  failures=$((failures + 1))
else
  echo "  (none)"
fi
echo "Host memory now:"
free -h | head -2

if [ "$failures" -gt 0 ]; then
  echo "ERROR: bench_down finished with $failures failure(s)" >&2
  exit 1
fi
