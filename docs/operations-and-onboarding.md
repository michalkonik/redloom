# Operations, First-Run Onboarding & Event Log Reference

## 1. Installing & Bootstrapping on a New Machine

1. **Clone & install Python environment:**
   ```bash
   git clone https://github.com/michalkonik/redloom.git
   cd redloom
   python3 -m venv .venv
   .venv/bin/pip install -e ".[dev]"
   ```
2. **Diagnose the host machine & actively verify tool health:**
   ```bash
   .venv/bin/harness doctor
   .venv/bin/harness doctor --json
   .venv/bin/harness doctor --refresh
   ```
   Reports OS/architecture, total/available host RAM, free disk space, GPUs, WiFi monitor-mode capability, Docker & `cybersec-kali` status, reachable local LLM endpoints (`llama-swap`, `ollama`, `lm-studio`, `vllm-local`), and active 3-state executable verification across all 39 curated tools:
   - **`READY`:** Resolved binary/script exists, is executable, and responded cleanly to a fast health probe (`--version` or `--help`, 5 s timeout, cached per process).
   - **`BROKEN`:** Path, virtualenv, or source checkout exists, but the target binary/entrypoint is missing, non-executable, a broken symlink, or failed its health probe (with the exact diagnostic error surfaced in CLI output, `--json`, and the Live Architecture UI).
   - **`MISSING`:** Not installed in `~/.tools` or `PATH`.

   When running `harness serve`, the same cached diagnostics are exposed via `GET /api/doctor`, invalidated on demand via `POST /api/doctor/refresh`, and surfaced live in the UI via `GET /api/architecture?refresh=true`.
3. **Run the AI-orchestrated first-run setup wizard:**
   ```bash
   .venv/bin/harness setup
   ```
   - Prompts for your local AI endpoint URL (e.g. `http://127.0.0.1:8080/v1`) and primary/utility model IDs first.
   - Feeds the `HostDiagnosis` to your AI model to produce a tailored setup plan.
   - Calibrates `config.yaml` RAM watermarks and Docker cgroup limits for the host's actual RAM (backing up existing `config.yaml` first).
   - Walks step-by-step through installing Go tools, isolated Python venv tools, git/binary tools, building `cybersec-kali`, and running `scripts/solo_test_tools.py`.
   - If any installation step fails, your AI model automatically inspects `stderr` and suggests a targeted fix command.
   - The exact same onboarding flow is available visually in the **Setup Wizard** modal at `http://127.0.0.1:8787`.

---

## 2. Key Configuration & Environment Variables

### `config.yaml` Highlights

| Section / Key | Default | Purpose |
|---|---|---|
| `server.host` / `server.port` | `127.0.0.1` / `8787` | Loopback-only UI & API bind (non-loopback refused in code). |
| `llm.base_url` | `http://127.0.0.1:8080/v1` | Local OpenAI-compatible `llama-swap` endpoint (cloud URLs refused). |
| `llm.roles.*` | `qwen3.8-flash-next-uncensored` (`utility_compactor`: `gemma-4-26b-a4b-pool`) | Per-component model routing (`orchestrator`, `strix`, `shannon`, `stride_gpt`, `vulnhuntr`, `utility_compactor`), overridable live in the UI. |
| `mission.min_iterations` / `max_iterations` | `50` / `60` | Bounded deep-assessment loop floor (before stagnation exit) and hard ceiling. |
| `mission.max_stagnation_escalations` | `3` | Livelock cap: wave escalations on global stagnation before the mission reports instead of spinning. |
| `mission.min_tries_per_area` / `max_technique_tiers` | `3` / `4` | Per-area breadth-first coverage depth and escalating `TECHNIQUE_TIERS` cap. |
| `mission.profiling_enabled` / `profiling_iterations` | `true` / `5` | Phase 0 `TargetProfiler` toggle and step budget. |
| `mission.chat_max_iterations` | `30` | Maximum ReAct tool iterations per `OperatorChatAgent` investigation. |
| `logging.level` | `INFO` | Event log level (`INFO` normal runs / `DEBUG` dev & tuning); below-level records dropped at write time. |
| `logging.console` / `logging.debug_detail_max_chars` | `true` / `4000` | Mirror kept events to stderr (`redloom` logger); clip cap for DEBUG detail strings. |
| `offensive.default_mode` | `aggressive` | `posture`, `aggressive`, or `full-spectrum` (switchable live in the UI). |
| `offensive.auto_discover_installed_tools` | `true` | Auto-registers 70+ installed security binaries from `~/.tools` and `PATH`. |
| `resource_guard.*` | `4.5 / 2.5 / 0.45 GB` (`92 / 96.5 / 99.4%`) | `GREEN / YELLOW / ORANGE / RED` RAM watermarks with `2.0 GB` hysteresis and `120 s` cooldown. |

### Optional Tool Environment Variables

- **Tier-2 Authenticated Probes (`harness/tools/tier2_auth.py`):**
  - `BH_AUTH_TOKEN_A`, `BH_AUTH_TOKEN_B` — pre-authenticated bearer tokens for two identities.
  - `BH_AUTH_USER_A`, `BH_AUTH_PASS_A`, `BH_AUTH_USER_B`, `BH_AUTH_PASS_B` — login credentials.
  - `BH_AUTH_LOGIN_URL`, `BH_AUTH_REGISTER_URL`, `BH_AUTH_EMAIL_DOMAIN`, `BH_AUTH_STATE_DIR` (default `/tmp/bh-auth-state`, `0600` files).
- **Strix Sub-Harness (`harness/tools/strixctl.py`):**
  - `BH_STRIX_BIN` (default `~/.venvs/strix/bin/strix`), `BH_STRIX_STATE_DIR` (default `/tmp/bh-strix-state`), `BH_STRIX_REQUIRE_DOCKER` (`1` by default).
  - `LLM_API_BASE` (default `http://127.0.0.1:8080/v1`), `STRIX_LLM` (default `openai/qwen3.8-flash-next-uncensored`), `LLM_API_KEY` (default `dummy`).

---

## 3. Event Log & Startup Diagnostics Reference

All operational events are appended to `~/.tools/logs/events.jsonl` (or `.runtime/logs/events.jsonl` if `~/.tools` is unwritable). Each record contains `event_id`, `run_id`, `seq`, `timestamp`, `severity`, `category`, `event_code`, `mission_id`, `component`, `message`, `details`, and `remediation_hint`.

### Log Levels (`logging.level`: `INFO` / `DEBUG`)

`config.yaml` exposes a `logging` section controlling what is written at write time:

```yaml
logging:
  level: "INFO"              # INFO = normal runs; DEBUG = development / tuning / troubleshooting
  console: true               # mirror kept events to stderr while the harness runs
  debug_detail_max_chars: 4000 # per-field clip cap for DEBUG detail strings
```

- **INFO (normal operation):** lifecycle (`RUN_STARTED`/`RUN_STOPPED`), mission/iteration decisions (`ITERATION_EVALUATED`), every tool/attack run (`TOOL_START`, `TOOL_RESULT` with exit code, duration, error kind and finding/asset/endpoint counts), scope & RAM launch decisions (`SCOPE_BLOCKED`, `TOOL_DEFERRED_RAM`), verifier outcomes (`FINDING_VERIFIED`, `VERIFY_NO_FINDINGS` for auditable zero-finding passes), gate approvals, benchmark suite/target results (`BENCH_SUITE_START`, `BENCH_TARGET_RESULT`, `BENCH_SUITE_COMPLETE`), waves (`WAVE_SYNTHESIZED`), checkpoints, self-reflections, and a **concise `LLM_DECISION` record for every LLM call** (role, model used, fallback flag, finish reason, token counts, JSON-parse state, 280-char decision excerpt).
- **DEBUG (tuning/troubleshooting):** everything above plus `TOOL_RESULT_DETAIL` (argv, stdout/stderr tails, signals, artifact path), `VERIFY_CHECK` records (per-verifier detail incl. finding titles and artifact hash target), and a paired DEBUG `LLM_DECISION` detail record (full prompt messages, raw content, reasoning trace, parsed JSON — each string clipped to `debug_detail_max_chars`).
- **LLM decisions are written at BOTH levels:** the concise INFO record is always present so decision mining works in normal runs; DEBUG only adds the deep detail pair. Records below the configured level are dropped before write and before UI subscriber fan-out (no log-file growth, no websocket chatter). `read_events(min_severity=...)` remains available for retrospective filtering.
- **Console mirror (`logging.console: true`, shipped default):** every kept record is also mirrored to stderr through the Python `redloom` logger (`[CATEGORY/EVENT_CODE] message`); dropped records never reach the console. `harness serve` additionally pins uvicorn's own `log_level` to `logging.level`. (Standalone subprocess tool scripts like `http_repeater` or `browser_crawler` keep their own stdout protocol — that output is captured as the tool artifact.)
- **Secrets hygiene:** `Authorization`/`Cookie` headers and tool env overrides (`_extra_env_overrides`) are never logged; DEBUG detail strings are clipped via `EventLogger.clip()`.
- Mining tip: `jq 'select(.event_code=="LLM_DECISION" and .severity=="INFO")' events.jsonl` gives the full decision ledger for harness-improvement analysis.

### Automatic Previous-Run Diagnostics (`StartupDiagnosticsAnalyzer`)

On every start (`harness serve` or `harness diagnostics`), the analyzer inspects the most recent previous `run_id` and proposes concrete `config.yaml` adjustments when critical or recurring errors are detected:

| Previous-Run Event Code(s) | Root Cause Detected | Automated `config.yaml` Proposal(s) |
|---|---|---|
| `RUN_STARTED` without `RUN_STOPPED` | Unclean shutdown (crash or host OOM kill) | Combined with RAM signals -> tighten RAM watermarks & concurrency |
| `RAM_RED_OOM_PAUSE`, `RAM_CHILD_TERMINATED`, `MISSION_PAUSED_LOW_RAM` | Severe host RAM pressure / OOM guard activation | Raise `resource_guard.green_min_available_gb`, set `resource_guard.green_max_concurrency: 1`, switch `llm.roles.utility_compactor` to primary model (single-model mode), lower `runner.docker_mem_limit` (`4g -> 2g`), lower `llm.max_context_ratio` (`0.60 -> 0.45`) |
| Repeated `RAM_ORANGE_PRESSURE` / `RAM_YELLOW_PRESSURE` | Frequent memory pressure during multi-hour runs | Lower `mission.compaction_interval_tries` (`8 -> 5`) |
| `LLM_TIMEOUT` | Local `llama-swap` model cold-load or long reasoning turn timeout | Double `llm.timeout_s` (up to `300.0s`) |
| `LLM_CONNECTION_ERROR`, `LLM_HTTP_ERROR` | `llama-swap` unreachable or swap/eviction error | Route `llm.roles.utility_compactor` to single primary model to avoid thrashing |
| `LLM_CONTEXT_OVERFLOW` | Prompt exceeded model `n_ctx` | Lower `llm.max_context_ratio` (`0.40`) and `mission.compaction_interval_tries` (`4`) |
| Repeated `LLM_REFUSAL_FALLBACK` (`>= 2`) | Censored model refusing authorized assessment role | Reassign `llm.roles.<role>` directly to `llm.fallback_uncensored_model` |
| Repeated `TOOL_TIMEOUT` (`>= 3`) | Quick tool scans consistently timing out | Increase `runner.quick_timeout_s` by `+60s` (up to `300s`) |
| Repeated `TOOL_RATE_LIMITED` (`>= 3`) | Targets frequently returning HTTP 429 / WAF blocks | Lower `runner.default_rate_limit_rps` to `1.0` |

Every applied proposal automatically saves a timestamped backup (`config.yaml.bak.<timestamp>`) and validates against `HarnessConfig` before writing.

---

## 4. Deterministic Dual-Proof Verifier Matrix (`harness/core/verifiers.py`)

The LLM never self-grades findings. Every reported finding must satisfy one of the **14 objective verifiers** backed by hashed artifacts in `SHA256SUMS`:

| Tier | `verifier_type` | Required Deterministic Evidence |
|---|---|---|
| **Tier A (PoC)** | `http_auth_bypass_diff` | Unauthenticated HTTP `200` with verified protected payload marker (`>=3` chars) or confirmed privileged share/BaaS access |
| **Tier A (PoC)** | `bola_cross_identity_diff` | Two-identity differential oracle: owner HTTP `200`, cross-tenant attacker HTTP `200` with normalized body similarity `>= 0.92`, and anonymous HTTP `401`/`403`/`302`/`307` |
| **Tier A (PoC)** | `mass_assignment_readback` | Privileged parameter injected on own profile/settings endpoint AND confirmed persisted via GET read-back (`readback_confirmed=True`) |
| **Tier A (PoC)** | `logic_abuse_readback` | Replayed coupon or tampered checkout parameter accepted AND confirmed via state read-back (`readback_confirmed=True`) |
| **Tier A (PoC)** | `strix_poc_validated` | Detached Strix agent finding with non-info severity, `strix_run_id` traceability, concrete PoC reference (`>=12` chars), and proof summary (`>=40` chars) |
| **Tier A (PoC)** | `sqli_data_read` | Confirmed injectable parameter + DBMS banner or benign non-sensitive row marker |
| **Tier A (PoC)** | `db_direct_access` | Direct DB client response containing verified database version/banner (`PostgreSQL`, `MySQL`, `redis_version`, `PONG`, `SQLite`) |
| **Tier A (PoC)** | `file_read_sha256` | Valid 64-hex SHA256 digest of benign marker file read |
| **Tier A (PoC)** | `wifi_lease_connectivity` | NetworkManager IP lease and connectivity verification on allowlisted SSID |
| **Tier B (Exposure)** | `cve_kev_match` | Explicit `CVE-YYYY-NNNNN` or matched deterministic Nuclei/Trivy template ID |
| **Tier B (Exposure)** | `exposed_port_or_service` | Open high-risk port/service banner, CDN origin-IP exposure, or SMB signing disabled (`signing:False`) |
| **Tier B (Exposure)** | `tls_crypto_weakness` | Explicit weak/deprecated TLS protocol (`TLS 1.0`/`1.1`/`SSLv3`), Heartbleed, or expired certificate |
| **Tier B (Exposure)** | `secret_or_sast_match` | File path + line number + rule ID from `gitleaks` or `semgrep` (secret values redacted) |
| **Tier B (Exposure)** | `account_posture_exposure` | Verified missing SPF/DKIM/DMARC, suspicious local endpoint posture, weak wireless config, or unbounded API consumption |

---

## 5. Persistent Artifacts & Target Dossier

- **Per-Mission Directory (`~/.tools/missions/<mission_id>/`):**
  - `mission.db` — SQLite WAL database (hypotheses, tries, lessons, findings, approvals, checkpoints, `coverage_areas`, `constraints`).
  - `target_profile.md` & `target_profile.json` — Phase 0 architecture & tech-stack profile (also acts as the resume marker).
  - `results.tsv` — Append-only Karpathy-style experiment ledger (one row per counted iteration).
  - `tries.jsonl` & `audit.jsonl` — Full try stream and SHA256 hash-chained policy audit log.
  - `artifacts/` + `artifacts/SHA256SUMS` — Raw tool outputs with integrity hashes.
  - `report.md`, `report.sarif` (SARIF 2.1.0), `handoff.json` — Final mission handoff reports.
- **Cross-Session State (`~/.tools/`):**
  - `playbook_memory.db` — Anonymized cross-mission technique priors.
  - `logs/events.jsonl` — Structured cross-run event log.
  - `logs/target_dossier.json` — Incremental `TargetDossierStore` powering the UI **Findings** tab (exportable as Markdown via `GET /api/findings/export`).

---

## 6. Running the Isolated Local Dress-Rehearsal Lab

```bash
# Start 127.0.0.1-only lab containers (DVWA, OWASP Juice Shop, Postgres, Redis)
docker compose -f docker/lab/docker-compose.yml up -d

# Solo-test installed tools and log versions
python3 scripts/solo_test_tools.py --out ~/.tools/versions.txt

# Run the full automated test suite (unit, API, deep loop, Tier-1/Tier-2, Strix, lab dress rehearsal)
.venv/bin/python3 -m pytest -v

# Tear down lab containers when done
docker compose -f docker/lab/docker-compose.yml down -v
```
