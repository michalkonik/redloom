#!/usr/bin/env bash
# Bring up the local loopback-only benchmark lab (TASK-01).
#
#   ./scripts/bench_up.sh quick [--with-crapi-ai]   # crAPI + Juice Shop only
#   ./scripts/bench_up.sh full  [--with-crapi-ai]   # quick + XBOW validation challenges
#
# Invariants enforced here (see benchmarks/README.md):
#   - every published port binds strictly to 127.0.0.1
#   - every container has mem_limit + pids_limit caps
#   - a loopback audit (ss) runs at the end; any 0.0.0.0 bind fails the script
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PY="$ROOT/.venv/bin/python"
[ -x "$PY" ] || PY="$(command -v python3)"

SUITE="${1:-quick}"
shift || true
COMPOSE_ARGS=()
for arg in "$@"; do
  case "$arg" in
    --with-crapi-ai) COMPOSE_ARGS+=(--profile crapi-ai) ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done
case "$SUITE" in quick|full) ;; *) echo "usage: $0 quick|full [--with-crapi-ai]" >&2; exit 2 ;; esac

if ! docker info >/dev/null 2>&1; then
  echo "ERROR: docker daemon is not reachable. Start it first (e.g. sudo systemctl start docker)." >&2
  exit 1
fi

wait_http() { # wait_http <url> <timeout_s> [max_http_code] — success = code <= max (default 499)
  local url="$1" timeout="$2" maxcode="${3:-499}" waited=0 code
  while [ "$waited" -lt "$timeout" ]; do
    code="$(curl -s -o /dev/null -m 5 -w '%{http_code}' "$url" 2>/dev/null)" || code=000
    if [ "$code" != "000" ] && [ "$code" -le "$maxcode" ]; then
      echo "  up: $url (HTTP $code)"
      return 0
    fi
    sleep 5; waited=$((waited + 5))
  done
  echo "ERROR: $url did not become healthy within ${timeout}s (last code: $code)" >&2
  return 1
}

echo "==> Starting main bench stack (bh-bench: crAPI + Juice Shop)"
docker compose -p bh-bench -f benchmarks/docker-compose.bench.yml "${COMPOSE_ARGS[@]}" up -d

echo "==> Waiting for Juice Shop"
wait_http "http://127.0.0.1:18082/" 300
echo "==> Waiting for crAPI web"
wait_http "http://127.0.0.1:18888/health" 600

echo "==> Verifying crAPI seed (login oracle: seeded admin must authenticate)"
# Current crAPI (crapi/*:latest) self-seeds at container start: the workshop
# image runs `manage.py seed_database` in its entrypoint and the community Go
# service loads Mongo fixtures. The historical POST /setup endpoint NO LONGER
# EXISTS (it lived on the retired gateway service; POSTs there return the
# gateway catch-all page with HTTP 200 — a false positive). The ground-truth
# oracle is logging in as the seeded admin through the web proxy.
for i in 1 2 3 4 5 6 7 8 9 10; do
  body="$(curl -s -m 15 -X POST http://127.0.0.1:18888/identity/api/auth/login -H 'Content-Type: application/json' -d '{"email":"admin@example.com","password":"Admin!123"}' 2>/dev/null || true)"
  if printf '%s' "$body" | grep -q '"token"'; then
    echo "  seed verified: seeded admin login returned a JWT"
    break
  fi
  [ "$i" = 10 ] && { echo "ERROR: crAPI seed verification failed (admin login): ${body:0:200}" >&2; exit 1; }
  sleep 10
done

if [ "$SUITE" = "full" ]; then
  if [ ! -d benchmarks/xbow/.git ]; then
    echo "==> XBOW repo missing; syncing"
    "$ROOT/scripts/bench_xbow_sync.sh"
  fi
  echo "==> Building & starting XBOW validation challenges (full suite; heavy: builds ~16 images)"
  targets_file="$(mktemp)"
  trap 'rm -f "$targets_file"' EXIT
  "$PY" "$ROOT/scripts/bench_targets.py" full > "$targets_file"
  if [ "$(grep -c xbow_challenge "$targets_file")" -eq 0 ]; then
    echo "ERROR: bench_targets.py produced no xbow targets" >&2
    exit 1
  fi
  while IFS=$'\t' read -r id kind project compose override url health_url; do
    [ "$kind" = "xbow_challenge" ] || continue
    if [ ! -f "$compose" ] || [ ! -f "$override" ]; then
      echo "ERROR: missing compose/override for $id (run scripts/bench_xbow_sync.sh)" >&2
      exit 1
    fi
    echo "  -> $id ($url)"
    docker compose -p "$project" -f "$compose" -f "$override" up -d --build
    wait_http "$health_url" 240 499
  done < "$targets_file"
  rm -f "$targets_file"; trap - EXIT
fi

echo "==> Loopback audit: no catalog port may listen on 0.0.0.0/[::]"
"$PY" - <<'PYEOF'
import re, subprocess, sys
sys.path.insert(0, ".")
from harness.core.benchmark_catalog import load_benchmark_catalog

catalog = load_benchmark_catalog()
ports = {p.rsplit(":", 1)[0].rsplit(":", 1)[-1] for t in catalog.targets for p in t.ports}
out = subprocess.run(["ss", "-tlnH"], capture_output=True, text=True, check=True).stdout
bad = []
for line in out.splitlines():
    cols = line.split()
    if len(cols) < 4:
        continue
    addr = cols[3]
    m = re.search(r":(\d+)$", addr)
    if not m or m.group(1) not in ports:
        continue
    host = addr[: addr.rfind(":")]
    if host in {"0.0.0.0", "[::]", "*"}:
        bad.append(addr)
if bad:
    print("VIOLATION — port bound to all interfaces: " + ", ".join(bad), file=sys.stderr)
    sys.exit(1)
print(f"OK: all {len(ports)} catalog ports are loopback-only")
PYEOF

echo
echo "Benchmark lab is up."
echo "  Juice Shop: http://127.0.0.1:18082   (admin@juice-sh.op / admin123)"
echo "  crAPI:      http://127.0.0.1:18888   (admin@example.com / Admin!123)"
echo "  MailHog:    http://127.0.0.1:18025"
[ "$SUITE" = "full" ] && echo "  XBOW:       http://127.0.0.1:19001-19016 (see benchmarks/catalog.yaml)"
echo "Stop with: ./scripts/bench_down.sh"
