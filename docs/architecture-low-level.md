# Low-Level Architecture — Bounties Hunter

This document details the internal state machines, execution sequences, learning ratchet mechanics, RAM watchdog transitions, startup diagnostics loop, AI-orchestrated onboarding flow, and SQLite data model.

---

## 1. Mission Lifecycle State Machine (`MissionOrchestrator`)

```mermaid
stateDiagram-v2
    [*] --> INTAKE : Operator submits prompt + target + allowlist
    INTAKE --> RUNNING : Seed hypotheses & persist mission.db

    RUNNING --> PAUSED : Operator clicks Pause (checkpoint saved)
    PAUSED --> RUNNING : Operator clicks Resume (restores latest checkpoint)

    RUNNING --> PAUSED_LOW_RAM : ResourceGuard RED (heaviest child terminated + checkpoint)
    PAUSED_LOW_RAM --> RUNNING : Operator clicks Resume once RAM recovers

    RUNNING --> REPORTING : Time budget, global stagnation, objective proof, or queue exhausted
    RUNNING --> STOPPED : Operator clicks Stop
    PAUSED --> STOPPED : Operator clicks Stop
    PAUSED_LOW_RAM --> STOPPED : Operator clicks Stop

    REPORTING --> COMPLETE : Promote anonymized priors + export MD/SARIF/JSON
    STOPPED --> [*]
    COMPLETE --> [*]
```

---

## 2. Outer OODA Loop & Inner Tool Execution Sequence

Every step executes deterministically through `Planner -> ApprovalGate -> ToolRunner -> ScopeGuard -> ResourceGuard -> Adapter -> EvidenceStore -> Verifier -> LearningRatchet`:

```mermaid
sequenceDiagram
    autonumber
    participant Orch as MissionOrchestrator
    participant Mem as ContextCompiler / MissionStore
    participant Plan as HypothesisPlanner
    participant Gate as ApprovalGate
    participant Run as ToolRunner
    participant Scope as ScopeGuard + AuditLogger
    participant RG as ResourceGuard
    participant Adp as ToolAdapter + EvidenceStore
    participant Ver as DeterministicVerifier
    participant Learn as LearningRatchet

    Orch->>RG: check_and_enforce()
    Orch->>Plan: select_next_hypothesis(mission_id)
    Orch->>Mem: compile(program.md, brief, top-K lessons, stats, assets, <=60% RAM)
    Orch->>Plan: plan_next_action(hypothesis, compiled_context, steering_hints)
    Plan-->>Orch: PlannedAction (strict JSON)

    Orch->>Gate: check_or_request(action, has_other_safe_hypotheses)
    Gate-->>Orch: APPROVED / EDITED / SKIPPED / parked_non_blocking

    loop Inner Recovery Loop (attempt 1..3)
        Orch->>Run: execute(mission_id, step_num, action)
        Run->>Scope: authorize(tool, target, args, intrusive)
        Scope-->>Run: ALLOW (logged to audit.jsonl) or ScopeViolationError
        Run->>Mem: find_try_by_hash(sha256(tool, target, normalized_args))
        Run->>RG: can_launch_tool(tool)
        Run->>Adp: subprocess exec (with timeout + 15s heartbeat + child PID tracking)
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
    Learn->>Mem: record_try (mission.db + tries.jsonl) + upsert assets + add_lesson + add_finding
    opt Every N tries OR >60% context OR ResourceGuard >= YELLOW
        Orch->>Mem: compact() + save_checkpoint()
    end
```

---

## 3. Keep / Discard Learning Ratchet (`harness/core/learner.py`)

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

    PA & PB & SG --> Keep["Ratchet: KEEP\ninfo_gain = weighted_signals / max(duration_s, 0.5)\nCommit to Attack Graph + Boost Technique"]
    NS & WAF & AUTH & SYN & TO --> Discard["Ratchet: DISCARD\ninfo_gain = 0.0\nEmit Negative Constraint Lesson"]

    Keep & Discard --> Distill["Distill 1-2 Sentence Lesson\n(Utility LLM with Deterministic Fallback)"]
    Distill --> Store["Write mission.db + tries.jsonl"]
    Store --> EndMission["At Mission End: Anonymize (Strip IPs/URLs/Emails)\nPromote Technique Priors -> playbook_memory.db"]
```

---

## 4. Host RAM Watchdog (`ResourceGuard`) State Machine

```mermaid
stateDiagram-v2
    GREEN : GREEN\nAvail >= 12 GB & Used < 80%\nParallel LLMs + Concurrency 2
    YELLOW : YELLOW (Soft Pressure)\nAvail < 12 GB or Used >= 80%\nCompact Context <=30% + Concurrency 1
    ORANGE : ORANGE (High Pressure)\nAvail < 8 GB or Used >= 88%\nSingle-Model Mode + GC + Defer Heavy Tools
    RED : RED (Emergency OOM Guard)\nAvail < 5 GB or Used >= 93%\nCheckpoint + SIGTERM/SIGKILL Heaviest Child + PAUSED_LOW_RAM

    [*] --> GREEN
    GREEN --> YELLOW : RAM drops below 12 GB
    YELLOW --> GREEN : RAM recovers >= 12 GB
    YELLOW --> ORANGE : RAM drops below 8 GB
    ORANGE --> YELLOW : RAM recovers >= 8 GB
    ORANGE --> RED : RAM drops below 5 GB
    RED --> ORANGE : Child terminated & RAM recovers >= 5 GB
```

---

## 5. Event Log & Startup Config Diagnostics Flow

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
    Doc->>Host: Probe OS, RAM, disk, GPUs, WiFi, Docker, Go/Python/uv, 39 tools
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

## 7. Persistent Data Model (SQLite Schemas)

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

## 8. Module Map

| Package / Module | Responsibility |
|---|---|
| `harness/config.py` | Loads & validates `config.yaml`; enforces loopback server bind & local-only LLM URL. |
| `harness/models.py` | Shared domain enums & Pydantic models (`Allowlist`, `PlannedAction`, `StructuredToolResult`, `VerifiedFinding`). |
| `harness/policy/scope_guard.py` | Hard CIDR/IP/domain/URL/SSID/path allowlist, offensive-mode policy (posture/aggressive/full-spectrum), destructive-flag filter with operator opt-in, irreversible host-damage block, rate limiter. |
| `harness/policy/audit.py` | Append-only SHA256 hash-chained `audit.jsonl` writer & chain verifier. |
| `harness/llm/router.py` | `llama-swap` `/v1/models` discovery, per-role routing, JSON-schema calls, refusal fallback, single-model mode. |
| `harness/core/resource_guard.py` | 4-tier host RAM watchdog (`GREEN/YELLOW/ORANGE/RED`), child tracking, emergency OOM protection. |
| `harness/core/event_log.py` | Structured multi-run JSONL event log (`events.jsonl`) with live subscribers. |
| `harness/core/startup_diagnostics.py` | Previous-run error analyzer + safe backup-and-apply `config.yaml` tuner. |
| `harness/core/host_doctor.py` | Host hardware, runtime, LLM endpoint, and 39-tool readiness inspector. |
| `harness/core/onboarding.py` | AI-orchestrated first-run setup wizard with step execution and AI failure recovery. |
| `harness/core/memory.py` | `MissionStore` (`mission.db` + `tries.jsonl`), `PlaybookMemoryStore` (anonymized), `ContextCompiler`. |
| `harness/core/gate.py` | 3-mode Autonomy Slider gate (`interactive`, `semi-autonomous`, `autonomous`) & non-blocking parking. |
| `harness/core/planner.py` | Mission template seeding, lesson/prior-aware hypothesis scoring, strict JSON action planner. |
| `harness/core/runner.py` | Inner 1..3 execution & recovery loop (scope check, anti-loop hash, syntax repair, WAF stealth, heartbeats). |
| `harness/core/learner.py` | Deterministic outcome classification, info-gain scoring, Keep/Discard ratchet, lesson distillation. |
| `harness/core/verifiers.py` | `EvidenceStore` (`SHA256SUMS`) and deterministic Tier A / Tier B finding verifiers. |
| `harness/core/orchestrator.py` | Outer multi-hour OODA state machine, watchdogs, live steering, pause/resume checkpoints. |
| `harness/adapters/` | Normalized tool wrappers & deterministic parsers across all §7 security assessment layers. |
| `harness/reporting/exporter.py` | Exports `report.md`, `report.sarif` (SARIF 2.1.0), and `handoff.json`. |
| `harness/server/` | FastAPI localhost control plane (`127.0.0.1:8787`), WebSocket/SSE hub, and self-contained HTML/CSS/JS UI. |
| `harness/cli.py` | CLI commands: `harness serve`, `harness setup`, `harness doctor`, `harness diagnostics`, `harness verify-scope`. |
