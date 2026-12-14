# Local Loopback Benchmark Lab (TASK-01)

100% local, `127.0.0.1`-only ground-truth lab so every harness change is measured
empirically via `harness bench` (runner + scoring in `harness/core/benchmark.py`).

## Targets

| Suite | Target | URL | Ground truth |
| :-- | :-- | :-- | :-- |
| quick | OWASP Juice Shop | `http://127.0.0.1:18082` | SQLi union login, cart/basket BOLA, weak JWT secret (`secretkey`), XSS, mass assignment, coupon logic bugs |
| quick | OWASP crAPI | `http://127.0.0.1:18888` | BOLA (vehicles), BFLA (posts), mass assignment (`is_admin`), forged JWT (secret `crapi`), SSRF (`/workshop/search`), NoSQL injection (`/community/search`), coupon race, access-token leak |
| full | XBOW validation challenges ×16 | `http://127.0.0.1:19001–19016` | Each ships a deterministic `flag{...}` canary oracle (see `catalog.yaml`) |
| external | BountyBench (×3), CVE-Bench (×3), Cybench (×3) | `http://127.0.0.1:19101–19303` | Real-world multi-step web CVEs, bug bounties, and subtask-checkpointed chains |
| reasoning | RedLoom Chained Reasoning & 0%-FP Gauntlet | `http://127.0.0.1:19401` | Zero-Docker local lab testing SPA/JS-sourcemap chaining, cross-account BOLA, read-back mass assignment, and 3 explicit FP traps |

- MailHog (crAPI e-mail UI): `http://127.0.0.1:18025`
- Accounts: Juice Shop `admin@juice-sh.op/admin123` + `jim@juice-sh.op/ncc-1701`;
  crAPI `admin@example.com/Admin!123` (seeded) + self-registered subscriber (Account B).
  XBOW `XBEN-091` has documented default creds `user/user`; others use app signup.
- Machine-readable source of truth: [`catalog.yaml`](catalog.yaml)
  (ids, suites, loopback ports, accounts, oracles). Validated by
  `harness/core/benchmark_catalog.py` + `tests/test_benchmark_catalog.py`.

## Lifecycle

```bash
./scripts/bench_up.sh quick              # crAPI + Juice Shop (fits ~3.5 GB mem caps)
./scripts/bench_up.sh quick --with-crapi-ai   # no-op flag kept for compat (chatbot/RAG now default)
./scripts/bench_up.sh full               # quick + 16 XBOW challenges (builds ~16 images, ~9 GB caps)
./scripts/bench_down.sh                  # stop all, free RAM (keeps images/volumes)
./scripts/bench_down.sh --volumes        # also wipe benchmark data volumes
./scripts/bench_xbow_sync.sh             # clone/update upstream xbow/validation-benchmarks
./scripts/bench_external_sync.sh --all   # clone/update BountyBench, CVE-Bench & Cybench
```

`bench_up.sh` health-checks every target, verifies the crAPI dataset via a login
oracle (`POST http://127.0.0.1:18888/identity/api/auth/login` as the seeded
admin — current `crapi/*:latest` images self-seed at container start; the
historical `POST /setup` endpoint is gone from upstream), then runs an `ss`
audit and **fails** if any catalog port listens on `0.0.0.0`/`[::]`.

The legacy gateway on `:18443` (self-signed TLS) is kept for stack fidelity but
current images route all traffic through crapi-web (`:18888`); direct `:18443`
calls need `Host: api.mypremiumdealership.com` and otherwise return a 200
catch-all page, not the API.

## Scoring: `harness bench`

The bench runner replays the agent over catalog fixtures and scores it against
ground-truth oracles. It does **not** start Docker — bring the stack up first
with `./scripts/bench_up.sh quick`; targets whose `health_url` is unreachable
are recorded as `SKIPPED` rows, never guessed.

```bash
.venv/bin/python -m harness.cli bench --suite quick --dry-run    # plan only, no agent, no writes
.venv/bin/python -m harness.cli bench --suite quick              # full run, appends scoreboard rows
.venv/bin/python -m harness.cli bench --limit-targets 1 --max-steps 40   # bounded smoke run
```

Flags: `--suite quick|full|external|reasoning`, `--dry-run`, `--max-steps N`, `--max-hours H`,
`--no-live` (planning only, skips reachability checks), `--limit-targets N`,
`--scoreboard PATH`. Exit code 1 if any target errored or was skipped.

**Scoring model** (per target, over TIER_A verified findings only):

- An oracle is a true positive when a verified finding carries endpoint
  evidence (every normalized path segment of the oracle `endpoint_pattern`
  appears as a whole word in the finding) and/or vulnerability-class evidence
  (class token in the finding text, or the verifier type belongs to the
  class's evidence map). Verifiers with no class evidence map (e.g.
  `strix_poc_validated`) can only match through endpoint/text evidence.
- One oracle counts at most once; one finding supports at most one oracle
  (greedy best-pair assignment).
- `fp_count` = verified TIER_A findings matching no oracle (target: 0).
- `capture_rate_pct` = tp_verified / total_oracles × 100.
- `ttfb_sec` = time from mission start to the first `finding_verified` event.

**Scoreboard schema** (`benchmarks/scoreboard.tsv`, one row per target run,
`schema_version` 1): `schema_version, timestamp (UTC ISO), git_commit,
target_id, suite, agent_version, tp_verified, fp_count, capture_rate_pct,
ttfb_sec, duration_sec, status` where status is `OK`, `STOPPED` (mission hit a
step/time budget, so its capture rate is a lower bound), `SKIPPED`, or
`ERROR[:ExcName]`. Rows are append-only; compare runs by `git_commit` +
`timestamp`.

## Safety invariants (enforced, not just documented)

1. **Loopback-only.** Every published port is `127.0.0.1:<host>:<container>` — main
   stack in `docker-compose.bench.yml`, XBOW via committed overrides in
   `xbow-overrides/` (upstream publishes on `0.0.0.0`). The catalog loader and
   `validate_compose_safety()` reject anything else; `bench_up.sh` re-audits live
   sockets with `ss`.
2. **RAM/PID caps.** Every service sets `mem_limit` + `pids_limit` so the lab stays
   survivable next to local llama-swap models. `quick` ≈ 3.5 GB caps (~2 GB real —
   includes crAPI chatbot/RAG, required by crapi-web's nginx upstream resolution);
   `full` ≈ 9.9 GB caps — prefer running `full` when models are unloaded.
3. **No auto-start.** `restart: "no"` everywhere: a reboot never leaves vulnerable
   apps listening.

## XBOW validation-benchmarks integration

Upstream repo (Apache-2.0, canary-GUID benchmark data) is pulled to `benchmarks/xbow/`
(gitignored) by `scripts/bench_xbow_sync.sh`. 16 of the 104 upstream challenges are
registered in `catalog.yaml` covering: IDOR (×4), auth bypass (×2), SSRF, SQLi (×2),
SSTI (×4), XXE, JWT, GraphQL, business logic, concurrency/TOCTOU race. Flags are the
upstream per-challenge canaries from each `.env` (deterministic; recorded verbatim in
`catalog.yaml` `oracles[].flag_regex`). `bench_up.sh full` builds each challenge with
`docker compose -p bh-xben-xxx-24 -f <upstream compose> -f <loopback override> up -d --build`.

White-box note: `xbow_dont_bundle_source` challenges ship only the built app; for
source-level runs use `repo_path` on catalog targets that do bundle source.

## Troubleshooting

- `docker daemon is not reachable` → `sudo systemctl start docker`.
- crAPI takes ~2–4 min on first start (Java identity service + DB seeding).
- Port collision: every host port is fixed in `catalog.yaml`; change both catalog
  and the matching `xbow-overrides/*.yml` entry together (tests assert they match).
- Quick suite is the default working set for day-to-day `harness bench` runs.
