# Low-Level Architecture — RedLoom

This document details the internal state machines, Phase 0 profiling and outer/inner OODA execution sequences, Keep/Discard learning ratchet with typed negative constraints, `ResourceGuard` transitions, Startup Diagnostics loop, AI-orchestrated onboarding sequence, SQLite data model, REST/WebSocket API, and complete module map.

---

## 1. Mission Lifecycle State Machine (`MissionOrchestrator`)

```mermaid
stateDiagram-v2
    [*] --> INTAKE : Operator submits prompt + target + allowlist
    INTAKE --> PROFILING : Persist mission.db (skip if target_profile.json exists on resume)
    PROFILING --> RUNNING : Write target_profile.md/.json + init 19-area CoverageMatrix + seed hypotheses

    RUNNING --> PAUSED : Operator clicks Pause (checkpoint saved)
    PAUSED --> RUNNING : Operator clicks Resume (restores latest checkpoint)

    RUNNING --> WAITING_RAM : ResourceGuard RED (checkpoint + SIGTERM/SIGKILL heaviest child + report top RAM holders)
    WAITING_RAM --> RUNNING : RAM recovers above hysteresis + cooldown (or operator resumes)
    RUNNING --> PAUSED_LOW_RAM : Manual/emergency low-RAM pause
    PAUSED_LOW_RAM --> RUNNING : Operator clicks Resume once RAM recovers

    RUNNING --> REPORTING : max_iterations (60) reached, time budget hit, stop_on_objective_proof, or stagnation/queue drained AFTER min_iterations (50)
    RUNNING --> STOPPED : Operator clicks Stop
    PAUSED --> STOPPED : Operator clicks Stop
    WAITING_RAM --> STOPPED : Operator clicks Stop
    PAUSED_LOW_RAM --> STOPPED : Operator clicks Stop

    REPORTING --> COMPLETE : Promote anonymized priors -> playbook_memory.db + export report.md / report.sarif / handoff.json
    STOPPED --> [*]
    COMPLETE --> [*]
```

---

## 2. Phase 0 Profiling & Outer/Inner OODA Execution Sequence

Every counted iteration executes deterministically through `TargetProfiler (Phase 0) -> CoverageMatrix -> HypothesisPlanner -> ApprovalGate -> ToolRunner -> ScopeGuard -> ResourceGuard -> Adapter -> EvidenceStore -> DeterministicVerifier -> LearningRatchet -> ResultsLedger + TargetDossierStore`:

```mermaid
sequenceDiagram
    autonumber
    participant Orch as MissionOrchestrator
    participant Prof as TargetProfiler (Phase 0)
    participant Cov as CoverageMatrix (19 areas)
    participant Mem as ContextCompiler / MissionStore
    participant Plan as HypothesisPlanner
    participant Gate as ApprovalGate
    participant Run as ToolRunner
    participant Scope as ScopeGuard + AuditLogger
    participant RG as ResourceGuard
    participant Adp as ToolAdapter + EvidenceStore
    participant Ver as DeterministicVerifier
    participant Learn as LearningRatchet + ResultsLedger

    opt target_profile.json absent & profiling_enabled=true
        Orch->>Prof: profile(target, target_kind, budget<=5)
        Prof->>Run: Deterministic baseline recon (http_probe / testssl / nmap / wifi / dns)
        Prof->>Mem: Write target_profile.md + target_profile.json + upsert assets
        Orch->>Cov: initialize(target_kind, profile_evidence)
        Orch->>Plan: seed_initial_hypotheses(coverage_areas, templates)
    end

    loop Bounded Campaign (min_iterations=50 .. max_iterations=60)
        Orch->>RG: check_and_enforce()
        Orch->>Plan: select_next_hypothesis(breadth-first min_tries_per_area, priority, priors)
        Orch->>Mem: compile(program.md, brief, TargetProfile, CoverageMatrix, lessons, constraints, <=60% RAM)
        Orch->>Plan: plan_next_action(hypothesis, compiled_context, steering_hints)
        Note over Plan: Enforces binary_available() gate, novelty hash check,<br/>and negative-constraint filtering before returning PlannedAction
        Plan-->>Orch: PlannedAction (strict JSON or TECHNIQUE_TIERS fallback)

        Orch->>Gate: check_or_request(action, has_other_safe_hypotheses)
        Gate-->>Orch: APPROVED / EDITED / SKIPPED / parked_non_blocking

        loop Inner Recovery Loop (attempt 1..3)
            Orch->>Run: execute(mission_id, step_num, action)
            Run->>Scope: authorize(tool, target, args, intrusive)
            Scope-->>Run: ALLOW (hash-chained audit.jsonl) or ScopeViolationError
            Run->>Mem: find_try_by_hash(sha256(tool, target, normalized_args))
            Run->>RG: can_launch_tool(tool)
            Run->>Adp: subprocess exec (timeout + 15s heartbeat + child PID tracking)
            Adp-->>Run: StructuredToolResult + artifact_path + SHA256SUMS
            alt error_kind == SYNTAX_ERR (once)
                Run->>Run: Repair CLI flags & retry
            else error_kind == RATE_LIMITED (once)
                Run->>Run: Switch rate limiter & args to stealth profile & retry
            end
        end

        Orch->>Ver: verify_result(StructuredToolResult)
        Ver-->>Orch: list[VerifiedFinding] (Tier A / Tier B only)
        Orch->>Learn: evaluate_and_commit(result, verified_findings)
        Learn->>Mem: record_try (mission.db + tries.jsonl + results.tsv) + upsert assets/endpoints/params
        Learn->>Mem: add_lesson + derive_negative_constraint() + add_finding + update TargetProfile & TargetDossier
        Orch->>Cov: register_try(layer, tier, proven)

        opt Layer stagnates (>=4 discards) OR queue drains below min_iterations
            Orch->>Plan: synthesize_followup_hypotheses() / requeue_for_deepening(tier + 1)
        end
        opt Every 8 tries OR >60% context OR ResourceGuard >= YELLOW
            Orch->>Mem: compact() + save_checkpoint()
        end
    end
```

---

## 3. Keep / Discard Learning Ratchet & Negative Constraints (`learner.py` + `autoresearch.py`)

```mermaid
flowchart LR
    Res["StructuredToolResult +\nVerifiedFindings"] --> Cls{"Deterministic\nOutcome Classifier"}

    Cls -- "Tier A Verified" --> PA["PROOF_A"]
    Cls -- "Tier B Verified" --> PB["PROOF_B"]
    Cls -- "New Assets / Endpoints / Params" --> SG["SIGNAL_GAIN"]
    Cls -- "Empty Result" --> NS["NO_SIGNAL"]
    Cls -- "429 / WAF" --> WAF["WAF_OR_RATE_LIMITED"]
    Cls -- "401 / 403" --> AUTH["AUTH_REQUIRED"]
    Cls -- "Bad Flags / Crash" --> SYN["SYNTAX_OR_ENV_ERR"]
    Cls -- "Timed Out" --> TO["TIMEOUT"]

    PA & PB & SG --> Keep["Ratchet: KEEP\ninfo_gain = weighted_signals / max(duration_s, 0.5)\nEnrich TargetProfile + TargetDossier + Boost Technique"]
    NS & WAF & AUTH & SYN & TO --> Discard["Ratchet: DISCARD\ninfo_gain = 0.0\nderive_negative_constraint() -> constraints table\n(WAF_LIMIT | BAD_FLAG | TIMEOUT_SCOPE | AUTH_WALL | DEAD_VECTOR | SCOPE_BOUNDARY)"]

    Keep & Discard --> Distill["Distill 1-2 Sentence Lesson\n(Utility LLM with Deterministic Fallback)"]
    Distill --> Store["Write mission.db + tries.jsonl + results.tsv"]
    Store --> EndMission["At Mission End: Anonymize (Strip IPs/URLs/Emails)\nPromote Technique Priors -> playbook_memory.db"]
```

---

## 4. Host RAM Watchdog (`ResourceGuard`) State Machine

Thresholds reflect the current `config.yaml` defaults (`poll_interval_s: 5.0`, `recovery_hysteresis_gb: 2.0`, `recovery_cooldown_s: 120.0`, `sigterm_grace_s: 5.0`):

```mermaid
stateDiagram-v2
    GREEN : GREEN\nAvail >= 4.5 GB & Used < 92.0%\nParallel LLMs + Concurrency = 2
    YELLOW : YELLOW (Soft Pressure)\nAvail < 4.5 GB or Used >= 92.0%\nCompact Context <=30% + Concurrency = 1
    ORANGE : ORANGE (High Pressure)\nAvail < 2.5 GB or Used >= 96.5%\nSingle-Model Mode + GC + Defer Heavy Tools
    RED : RED (Emergency OOM Guard)\nAvail < 0.45 GB or Used >= 99.4%\nCheckpoint + SIGTERM/SIGKILL Heaviest Child\n-> WAITING_RAM / PAUSED_LOW_RAM (Logs Top RAM Holders)

    [*] --> GREEN
    GREEN --> YELLOW : Avail < 4.5 GB or Used >= 92.0%
    YELLOW --> GREEN : Avail >= 4.5 GB + hysteresis & Used < 92.0%
    YELLOW --> ORANGE : Avail < 2.5 GB or Used >= 96.5%
    ORANGE --> YELLOW : RAM recovers above ORANGE + hysteresis
    ORANGE --> RED : Avail < 0.45 GB or Used >= 99.4%
    RED --> ORANGE : Child terminated + RAM recovers + cooldown
```

---

## 5. Event Log & Startup Config Diagnostics Flow

### 5a. Log Levels, Write-Time Filtering & the LLM Decision Ledger

`EventLogger` is the single structured sink for every check, event, test, attack, and result. Its level behavior is driven by `config.yaml`:

```yaml
logging:
  level: "INFO"                # INFO = normal runs; DEBUG = development / tuning / troubleshooting
  console: true                # mirror kept records to stderr via the Python `redloom` logger
  debug_detail_max_chars: 4000 # per-field clip cap applied to DEBUG detail strings
```

Flow inside `EventLogger.emit()`:

1. **Write-time level filter:** the record's severity is compared against `logging.level` *before* the file append and *before* live subscriber (WebSocket Event Log panel) fan-out. Below-threshold records are dropped entirely (returned as `seq=0` phantom records; no log growth, no UI chatter).
2. **Paired dual-level LLM decision logging (`EventLogger.decision()`):** the LLM router calls it after **every** successful `chat()`. It always writes a concise **INFO** `LLM_DECISION` summary (role, model, fallback flag, finish reason, token counts, JSON-parse state, 280-char decision excerpt) so the decision ledger is mineable in normal INFO runs. When `logging.level: DEBUG`, it additionally writes a paired **DEBUG** detail record (full prompt messages, raw content, reasoning trace, parsed JSON — each string clipped to `debug_detail_max_chars`).
3. **Per-phase detail events:** `TOOL_START`/`TOOL_RESULT` (INFO) around every attack/tool execution with exit code, duration, `error_kind`, and finding/asset/endpoint counts; `TOOL_RESULT_DETAIL` (DEBUG) adds argv, stdout/stderr tails, signals, artifact path. `SCOPE_BLOCKED` / `TOOL_DEFERRED_RAM` record launch gate decisions; `ITERATION_EVALUATED` / `WAVE_SYNTHESIZED` record ratchet & planning decisions; `VERIFY_CHECK` (DEBUG) plus `VERIFY_NO_FINDINGS` / `FINDING_VERIFIED` (INFO) make every verifier outcome auditable; `BENCH_SUITE_START` / `BENCH_TARGET_RESULT` / `BENCH_SUITE_COMPLETE` cover `harness bench` runs.

### 5b. Startup Diagnostics

On every harness start, `StartupDiagnosticsAnalyzer` inspects the previous run's events in `events.jsonl` **before** emitting `RUN_STARTED` for the new run:

```mermaid
sequenceDiagram
    participant Prev as Previous Run (run-prev)
    participant Log as events.jsonl
    participant Curr as New Startup (run-curr)
    participant Diag as StartupDiagnosticsAnalyzer
    participant Op as Operator (CLI / Web UI)
    participant Cfg as config.yaml

    Prev->>Log: RUN_STARTED
    Prev->>Log: WARNING RAM_YELLOW_PRESSURE
    Prev->>Log: ERROR LLM_TIMEOUT / LLM_CONTEXT_OVERFLOW
    Prev->>Log: CRITICAL RAM_RED_OOM_PAUSE (or crashes without RUN_STOPPED)

    Note over Curr: New agent launch (harness serve / harness diagnostics)
    Curr->>Diag: analyze_previous_run()
    Diag->>Log: Read all events for last run_id
    Diag->>Diag: Detect unclean shutdown, RAM OOM, LLM timeout/overflow/refusals, tool errors
    Diag-->>Curr: StartupDiagnosticReport + list[ConfigChangeProposal]
    Curr->>Log: STARTUP_DIAGNOSTICS_COMPLETE + RUN_STARTED
    Curr-->>Op: Display Startup Diagnostics Banner / CLI Summary

    opt Operator clicks "Apply (Backup)" or runs --apply-all
        Op->>Cfg: Backup config.yaml -> config.yaml.bak.<timestamp>
        Op->>Cfg: Validate against HarnessConfig schema & apply patch
        Op->>Log: CONFIG_PROPOSAL_APPLIED
    end
```

---

## 6. AI-Orchestrated First-Run Host Setup Sequence

```mermaid
sequenceDiagram
    participant Op as Operator (New Machine)
    participant CLI as harness setup / Web Wizard
    participant Doc as HostDoctor
    participant AI as Operator AI Model (llama-swap / local)
    participant Onb as OnboardingOrchestrator
    participant Host as Host OS / ~/.tools / Docker

    Op->>CLI: Provide AI endpoint URL + primary/utility model ID
    CLI->>Doc: diagnose(extra_llm_endpoints)
    Doc->>Host: Probe OS, RAM, disk, GPUs, WiFi, Docker, Go/Python/uv, 39 curated tools
    Doc-->>CLI: HostDiagnosis + RAM-calibrated recommended_config

    CLI->>Onb: build_setup_plan(llm_base_url, primary_model, utility_model)
    Onb->>AI: Send HostDiagnosis + candidate provisioning steps (JSON schema)
    AI-->>Onb: Tailored SetupPlan summary + host warnings + ordered steps

    loop For each SetupStep (operator approves / runs / skips)
        CLI->>Onb: execute_step(step_id)
        alt step == apply-host-config
            Onb->>Host: Backup & write calibrated config.yaml
        else shell provisioning step
            Onb->>Host: Execute install/build/verify command
            alt rc != 0
                Onb->>AI: Diagnose stderr & propose concrete fix command
                AI-->>Onb: ai_recovery_advice
                Onb-->>Op: Show failure + AI troubleshooting advice for retry
            end
        end
    end

    Onb->>Host: Save setup_state.json (setup_completed=true) + emit SETUP_COMPLETE
```

---

## 7. Persistent Data Model (`schemas/mission.sql` + `schemas/playbook_memory.sql`)

```mermaid
erDiagram
    MISSIONS ||--o{ CHAT_MESSAGES : contains
    MISSIONS ||--o{ ASSETS : discovers
    MISSIONS ||--o{ HYPOTHESES : tracks
    MISSIONS ||--o{ TRIES : executes
    MISSIONS ||--o{ LESSONS : distills
    MISSIONS ||--o{ FINDINGS : verifies
    MISSIONS ||--o{ APPROVALS : gates
    MISSIONS ||--o{ CHECKPOINTS : snapshots
    MISSIONS ||--o{ COVERAGE_AREAS : tracks
    MISSIONS ||--o{ CONSTRAINTS : records
    HYPOTHESES ||--o{ TRIES : tested_by
    HYPOTHESES ||--o{ FINDINGS : proven_by
    HYPOTHESES ||--o{ APPROVALS : gated_by
    TRIES ||--o{ LESSONS : yields
    TRIES ||--o{ FINDINGS : evidences

    MISSIONS {
        text id PK
        text prompt
        text target
        text command_type
        text autonomy_mode
        text status
        real max_hours
        text config_json
    }
    COVERAGE_AREAS {
        int id PK
        text mission_id FK
        text area_key
        text layer
        text title
        real priority
        text status
        int tier_tested
        int tries
        text reason
    }
    CONSTRAINTS {
        int id PK
        text mission_id FK
        text scope_key
        text constraint_type
        text pattern
        text remediation
    }
    HYPOTHESES {
        int id PK
        text mission_id FK
        text title
        text component
        text layer
        real priority
        text status
        int attempts
        int max_attempts
    }
    TRIES {
        int id PK
        text mission_id FK
        int hypothesis_id FK
        int step_num
        text tool_name
        text command_hash
        real duration_s
        text outcome_class
        real info_gain_score
        text ratchet_decision
        text lesson_learned
        text artifact_path
    }
    FINDINGS {
        int id PK
        text mission_id FK
        int hypothesis_id FK
        int try_id FK
        text tier
        text severity
        text title
        text cve_cwe
        text affected_asset
        text verifier_type
        text proof_summary
    }
    LESSONS {
        int id PK
        text mission_id FK
        int source_try_id FK
        text scope_key
        text lesson_text
        real confidence
    }
    TECHNIQUE_PRIORS {
        int id PK
        text tech_stack
        text layer
        text tool_name
        text profile_args_pattern
        int runs_count
        int success_count
        int block_count
        real avg_duration_s
        real avg_info_gain
    }
```

---

## 8. Localhost REST, WebSocket & SSE API (`harness/server/app.py`)

| Endpoint | Purpose |
|---|---|
| `GET /` | Serves the single-page operator UI (`index.html`, `styles.css`, `app.js`). |
| `GET /api/health` | Live host RAM, `ResourceGuard` state, active mission summary, and runtime health. |
| `GET /api/models` · `POST /api/models/assign` | Discover live `/v1/models` from `llama-swap` and assign models per component role. |
| `GET /api/doctor` · `POST /api/doctor/refresh` | Returns cached `HostDoctor` 3-state (`READY`/`BROKEN`/`MISSING`) host & tool diagnostics (`?refresh=true` or `POST /api/doctor/refresh` busts the probe cache). |
| `GET /api/architecture` | Returns live tool/sub-harness readiness map (including `BROKEN` diagnostics; supports `?refresh=true`), currently active tool, and chronological action plan. |
| `POST /api/chat` · `POST /api/chat/stop` | Conversational `OperatorChatAgent` prompt turn (auto-detects targets, runs tools, or launches missions) and stop signal. |
| `GET /api/findings` · `GET /api/findings/export` · `POST /api/findings/clear` | Query, Markdown-export, or clear the incremental `TargetDossierStore`. |
| `GET /api/missions` · `POST /api/missions` · `GET /api/missions/{id}` | List, launch, or inspect background `MissionOrchestrator` campaigns. |
| `GET /api/missions/{id}/coverage` · `GET /api/missions/{id}/profile` | Inspect the 19-area `CoverageMatrix` snapshot and Phase 0 `TargetProfile`. |
| `POST /api/missions/{id}/steer` · `POST /api/missions/{id}/mode` | Inject mid-run steering hints or switch Autonomy Mode live. |
| `POST /api/missions/{id}/pause` · `/resume` · `/stop` | Pause (checkpoint), resume, or stop a running campaign. |
| `POST /api/missions/{id}/approvals/{approval_id}` | Resolve pending approval cards (`APPROVED`, `EDITED`, `SKIPPED`). |
| `GET /api/missions/{id}/artifacts/{filename}` | Download hashed mission artifacts (`target_profile.md`, `results.tsv`, `report.md`, `report.sarif`, `handoff.json`). |
| `GET /api/events` · `GET /api/diagnostics/startup` · `POST /api/diagnostics/apply` | Query `events.jsonl`, inspect previous-run diagnostics, and apply validated `config.yaml` patches. |
| `GET /api/onboarding/status` · `POST /api/onboarding/plan` · `/step` · `/complete` | Drive the AI-orchestrated first-run setup wizard. |
| `GET /api/profiles` · `GET /api/profiles/{id}` · `GET /api/profiles/{id}/raw` · `POST /api/profiles/{id}/retest` · `POST /api/profiles/sync` | List, view, download, re-test, and GitHub-sync permanent target `.md` profiles (`profiles/BP-XXXX-APP-NN-*.md`). |
| `GET /api/bounties` · `POST /api/bounties/create` · `GET /api/bounties/{id}` · `POST /api/bounties/{id}/accounts` | Manage bug bounty program briefs (`bounties/BP-XXXX-*.md`) and operator-provided test accounts. |
| `GET /api/reports` · `GET /api/reports/{id}` · `GET /api/reports/{id}/raw` | List, view, and download submission-ready qualifying bounty finding reports (`reports/BP-XXXX-RPT-NN-*.md`). |
| `GET /api/brain` | Inspect the dynamically loaded Markdown brain (`program.md`, `playbooks/*.md`, `skills/*/SKILL.md`) and live READY/missing Tool & Secondary Harness Catalog. |
| `WS /ws` · `GET /api/stream` | Real-time WebSocket and SSE streams for activity heartbeats, planning ratchet rounds, tool runs, tries, findings, dossier/vault updates, and RAM alerts. |

---

## 9. Module Map

| Package / Module | Responsibility |
|---|---|
| `harness/config.py` | Loads & validates `config.yaml`; enforces loopback server bind, local-only LLM URL, offensive mode, logging level (`DEBUG`/`INFO`), and deep-loop parameters. |
| `harness/models.py` | Shared domain enums & Pydantic models (`Allowlist`, `OffensiveMode`, `PlannedAction`, `StructuredToolResult`, `VerifiedFinding`). |
| `harness/policy/scope_guard.py` | Hard CIDR/IP/domain/URL/SSID/path allowlist, Offensive Capability Mode (`posture`/`aggressive`/`full-spectrum`), irreversible host-damage block, token-bucket rate limiter. |
| `harness/policy/audit.py` | Append-only SHA256 hash-chained `audit.jsonl` writer & chain verifier. |
| `harness/llm/router.py` | `llama-swap` `/v1/models` discovery, per-role routing, JSON-schema calls, refusal fallback, single-model mode; emits the dual-level `LLM_DECISION` record after every call. |
| `harness/core/resource_guard.py` | 4-tier host RAM watchdog (`GREEN/YELLOW/ORANGE/RED`), hysteresis/cooldown, child tracking, top memory holder reporting, emergency OOM protection. |
| `harness/core/event_log.py` | Structured multi-run JSONL event log (`events.jsonl`) with live subscribers, write-time DEBUG/INFO level filtering, dual-level `decision()` logging, and optional stderr console mirror. |
| `harness/core/startup_diagnostics.py` | Previous-run error analyzer + safe backup-and-apply `config.yaml` tuner. |
| `harness/core/host_doctor.py` | Host hardware, runtime, LLM endpoint, and 39-tool readiness inspector. |
| `harness/core/onboarding.py` | AI-orchestrated first-run setup wizard with step execution and AI failure recovery. |
| `harness/core/tool_discovery.py` | Host-wide discovery and `GenericCliAdapter` registration for 70+ security binaries across `~/.tools` and `PATH`. |
| `harness/core/autoresearch.py` | Pure state contracts: `TargetProfile` (`target_profile.json`), `ResultsLedger` (`results.tsv`), `ALL_ASSESSMENT_LAYERS` (17 layers), and `derive_negative_constraint()`. |
| `harness/core/profiler.py` | Phase 0 `TargetProfiler` executing baseline recon and writing `target_profile.md` + `target_profile.json`. |
| `harness/core/coverage.py` | 19-area `CoverageMatrix` backed by SQLite `coverage_areas` (tracks applicability, tier depth, tries, and saturation). |
| `harness/core/memory.py` | `MissionStore` (`mission.db` + `tries.jsonl`), `PlaybookMemoryStore` (anonymized priors), `ContextCompiler` (Context Window as RAM). |
| `harness/core/dossier.py` | Incremental cross-session `TargetDossierStore` (`target_dossier.json`) powering the Findings tab and Markdown export. |
| `harness/core/gate.py` | 3-mode Autonomy Slider (`interactive`, `semi-autonomous`, `autonomous`) & non-blocking hypothesis parking. |
| `harness/core/planner.py` | Mission templates, `TECHNIQUE_TIERS` escalating genealogies, `binary_available()` efficiency gate, novelty hash gate, cross-seeding synthesis, and `requeue_for_deepening()`. |
| `harness/core/runner.py` | Inner 1..3 execution & recovery loop (scope check, anti-loop hash, syntax repair, WAF stealth, 15 s heartbeats). |
| `harness/core/learner.py` | Deterministic outcome classification, info-gain scoring, Keep/Discard ratchet, typed negative constraints, lesson distillation. |
| `harness/core/verifiers.py` | `EvidenceStore` (`SHA256SUMS`) and 14 deterministic Tier A / Tier B finding verifiers. |
| `harness/core/orchestrator.py` | Outer multi-hour bounded (50–60 iter) campaign state machine, watchdogs, live steering, pause/resume checkpoints. |
| `harness/core/markdown_brain.py` | Dynamic mtime-cached loader for `program.md`, `playbooks/*.md`, and `skills/*/SKILL.md` + `build_live_tool_catalog()` / `format_tool_catalog_for_prompt()` giving the AI live capability awareness. |
| `harness/core/bounty_docs.py` | `/create-bounty-document` analyzer & `/add-bounty-account` store (`bounties/BP-XXXX-*.md` in private vault). |
| `harness/core/profile_library.py` | Persistent per-target Markdown profile library (`profiles/BP-XXXX-APP-NN-*.md`) with private GitHub vault sync (`profiles/`, `bounties/`, `reports/`). |
| `harness/core/bounty_planner.py` | Phase 0a bounty/attachment `.md` intake + Phase 0c `BountyPlanRefiner` Karpathy Keep/Discard planning ratchet (`plan_results.tsv`, 6-axis `score_assessment_plan()`). |
| `harness/core/bounty_reports.py` | `BountyReportLibrary` & `assess_finding_qualification()` generating submission-ready `reports/BP-XXXX-RPT-NN-*.md` with reward justification and vault sync. |
| `harness/core/chat_agent.py` | Conversational ReAct `OperatorChatAgent` for live Q&A, skills (`/create-bounty-document`, `/add-bounty-account`), `BP-XXXX`/`APP-NN` ID resolution, `.md` attachments, and iterative tool investigations. |
| `harness/adapters/` | First-class tool adapters (`network.py`, `web.py`, `surface.py`, `auth.py`, `strix.py`, `code_and_host.py`, `wireless_and_social.py`, `registry.py`). |
| `harness/tools/` | Built-in zero-dependency Python probes and controllers (`http_probe.py`, `tier1_surface.py`, `tier2_auth.py`, `strixctl.py`). |
| `harness/reporting/exporter.py` | Exports `report.md`, `report.sarif` (SARIF 2.1.0), and `handoff.json`. |
| `harness/server/` | FastAPI localhost control plane (`127.0.0.1:8787`), WebSocket/SSE hub, and 7-tab HTML/CSS/JS operator UI. |
| `harness/cli.py` | CLI commands: `harness serve`, `harness setup`, `harness doctor`, `harness diagnostics`, `harness verify-scope`. |

---

## 10. Bounty-Driven Pre-Execution Karpathy Planning Ratchet & Qualifying Reports

When a mission launches with a bounty brief (`BP-XXXX` or an attached `.md` file in chat), `MissionOrchestrator` executes a strict 5-stage sequence before and during execution:

```mermaid
flowchart LR
    A["Phase 0a: Intake<br/>Parse BP-XXXX / attached .md<br/>+ Vault Profile + Test Accounts<br/>Enforce Out-of-Scope & Must-Not-Do"] --> B["Phase 0b: Initial Profiling<br/>TargetProfiler -> Initial .md Profile<br/>profiles/BP-XXXX-APP-NN-slug.md"]
    B --> C["Phase 0c: Karpathy Plan Ratchet<br/>BountyPlanRefiner (N rounds)<br/>6-Axis Metric -> KEEP / DISCARD<br/>plan_results.tsv + assessment_plan.md"]
    C --> D["Execution: OODA Campaign<br/>Excluded layers = NOT_APPLICABLE<br/>Hypotheses ordered by reward ROI"]
    D --> E["Qualifying Finding Reports<br/>assess_finding_qualification()<br/>reports/BP-XXXX-RPT-NN-slug.md<br/>Auto-commit & push to Private Vault"]
```

- **Karpathy Planning Ratchet (`BountyPlanRefiner`):** Reuses `ResultsLedger` (`mission_dir/plan_results.tsv`) and evaluates every candidate plan mutation against a deterministic 100-point rubric (`policy_compliance` 25 pts, `reward_alignment` 25 pts, `tool_realism` 20 pts, `surface_leverage` 15 pts, `harness_staging` 10 pts, `breadth_clarity` 5 pts). Strictly higher-scoring mutations are kept (`KEEP`); regressions are discarded (`DISCARD`) and logged so later rounds do not repeat failed mutations.
- **Submission-Ready Qualifying Reports (`BountyReportLibrary`):** Whenever `DeterministicVerifier` confirms a Tier A or Tier B finding, `assess_finding_qualification()` checks in-scope/out-of-scope rules, non-qualifying exclusions, qualifying vulnerability matches, and reward-tier tables. Qualifying findings are persisted to `reports/BP-XXXX-RPT-NN-<slug>.md` in the configured private GitHub vault repository, synced automatically, and surfaced in the UI with one-click **Copy .md** and **Download .md**.
