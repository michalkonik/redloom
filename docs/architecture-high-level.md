# High-Level Architecture — RedLoom

This document describes the current system context, dual execution engines, trust boundaries, local LLM routing topology, host RAM protection model, operator autonomy & offensive-mode controls, and UI workspace architecture of **RedLoom**.

---

## 1. System Context & Trust Boundaries

Every component runs strictly on the local workstation (`127.0.0.1`). Zero telemetry, prompts, credentials, or tool outputs leave the host for cloud LLM APIs.

```mermaid
flowchart TB
    Browser["Operator Browser UI (http://127.0.0.1:8787)<br/>Chat + Attach .md + Auto-Target & BP/APP ID Resolution, 3-Mode Autonomy Slider,<br/>7 Live Tabs (Architecture, Models, Hypotheses, Try Ledger, Findings, Profiled Apps/Vault, Events)"]

    subgraph ControlPlane["Local Control Plane (FastAPI + Python Async Runtime)"]
        API["REST / WebSocket / SSE API (harness/server/app.py)"]
        ChatAgent["OperatorChatAgent (Interactive ReAct + /create-bounty-document + /add-bounty-account)"]
        Orch["MissionOrchestrator (Phase 0a Intake -> 0b Profile -> 0c Karpathy Plan Ratchet -> OODA)"]
        PlanRefiner["BountyPlanRefiner (Karpathy Keep/Discard Planning Ratchet + plan_results.tsv)"]
        Profiler["TargetProfiler (Phase 0b -> target_profile.md/.json + Vault Profile)"]
        Coverage["CoverageMatrix (19 Areas / 17 Layers + Policy Exclusions)"]
        Planner["HypothesisPlanner (TECHNIQUE_TIERS + Priors + Novelty & Binary Gate)"]
        Learner["LearningRatchet (Keep/Discard + Typed Negative Constraints + results.tsv)"]
        Runner["ToolRunner (Inner 1..3 Retry + Anti-Loop + Heartbeat)"]
        Memory["ContextCompiler & MissionStore (Context Window as RAM)"]
        Dossier["TargetDossierStore (Incremental Findings Dossier)"]
        Vault["Private GitHub Vault Libraries<br/>BountyProgramLibrary (BP-XXXX) + ProfileLibrary (APP-NN) + BountyReportLibrary (RPT-NN)"]
        ResGuard["ResourceGuard (4-Tier Host RAM Watchdog)"]
        Gate["ApprovalGate (interactive / semi-autonomous / autonomous)"]
        Verifier["DeterministicVerifier (9 Tier A PoC + 5 Tier B Exposure)"]
        Onb["HostDoctor & OnboardingOrchestrator"]
        Diag["EventLogger & StartupDiagnosticsAnalyzer"]
    end

    subgraph LLMPlane["Local LLM Plane (llama-swap on 127.0.0.1:8080 — Zero Cloud)"]
        Router["LlamaSwapRouter (/v1/models Discovery + Refusal Fallback)"]
        Primary["Primary Uncensored Lane<br/>qwen3.8-flash-next-uncensored<br/>(orchestrator, strix, shannon, stride_gpt, vulnhuntr)"]
        Utility["Parallel Utility / Compaction Lane<br/>gemma-4-26b-a4b-pool<br/>(Lesson Distillation, Compaction, Benign Parsing)"]
    end

    subgraph PolicyPlane["Hard Security Boundary (Code-Enforced Before Any Binary)"]
        Scope["ScopeGuard (Allowlist + Offensive Mode Policy<br/>+ Irreversible-Host-Damage Blocker)"]
        Rate["TokenBucketRateLimiter (Default 5 rps / Stealth 0.5 rps)"]
        Audit["Append-Only Hash-Chained Audit Log (audit.jsonl)"]
    end

    subgraph ExecPlane["Isolated Execution Plane (Cgroup-Capped)"]
        Builtin["Built-in Python Probes (Zero External Binaries)<br/>http_probe, surface_intel, side_door_probe, api_exhaustion, auth_fuzz"]
        Native["Host & Auto-Discovered Tools (~/.tools + PATH, 70+ binaries)"]
        Kali["cybersec-kali Container (--memory 4g --pids-limit 256)"]
        SubAgents["Secondary Harnesses<br/>strixctl (Detached Docker Strix), shannon, stride_gpt,<br/>vulnhuntr, hexstrike_mcp, promptfoo, garak"]
    end

    subgraph Storage["Persistent State, Telemetry & Handoff"]
        MissionDB[("mission.db (SQLite WAL)<br/>hypotheses, tries, lessons, findings,<br/>approvals, checkpoints, coverage_areas, constraints")]
        PlaybookDB[("playbook_memory.db (SQLite)<br/>Anonymized Cross-Mission Technique Priors")]
        DossierFile["target_dossier.json (Cross-Session Findings Dossier)"]
        EventsLog["events.jsonl (Cross-Run Structured Event Log)"]
        Artifacts["artifacts/ + SHA256SUMS + tries.jsonl + results.tsv + target_profile.md"]
        Reports["Handoff Reports (report.md, report.sarif, handoff.json)"]
    end

    Browser <--> API
    API <--> ChatAgent
    API <--> Orch
    API <--> Onb
    API <--> Diag
    API <--> Gate
    API <--> Dossier
    ChatAgent <--> Router
    ChatAgent --> Scope
    ChatAgent --> Dossier
    Orch --> Profiler
    Orch --> PlanRefiner
    Orch <--> Vault
    ChatAgent <--> Vault
    PlanRefiner <--> Router
    Orch <--> Coverage
    Orch <--> Planner
    Orch <--> Runner
    Orch <--> Learner
    Orch <--> Memory
    Orch <--> ResGuard
    Orch <--> Gate
    Orch --> Verifier
    Orch --> Dossier
    Orch --> Reports
    Planner <--> Router
    Learner <--> Router
    Profiler <--> Router
    Onb <--> Router
    Router --> Primary
    Router --> Utility
    ResGuard --> Memory
    ResGuard --> Router
    ResGuard --> Runner
    Runner --> Scope
    Scope --> Rate
    Rate --> Audit
    Audit --> Builtin
    Audit --> Native
    Audit --> Kali
    Audit --> SubAgents
    Runner --> Artifacts
    Orch <--> MissionDB
    Learner <--> MissionDB
    Learner <--> PlaybookDB
    Dossier --> DossierFile
    Diag <--> EventsLog
    Orch --> EventsLog
    ResGuard --> EventsLog
    Router --> EventsLog
```

---

## 2. Dual Execution Engines

RedLoom combines two complementary agent loops that share `ScopeGuard`, `ResourceGuard`, `LlamaSwapRouter`, `AdapterRegistry`, and `TargetDossierStore`:

| Engine | Module | Trigger | Purpose & Horizon |
|---|---|---|---|
| **Conversational ReAct Agent** | `harness/core/chat_agent.py` (`OperatorChatAgent`) | Freeform operator prompts, host/tool/config questions, LAN discovery, ad-hoc investigations | Interactive Reason → Act → Observe loop (`chat_max_iterations: 30`). Auto-detects session targets from natural language, pivots dynamically across host tools, and updates the Live Architecture action plan and Target Findings Dossier in real time. |
| **Deep Campaign Orchestrator** | `harness/core/orchestrator.py` (`MissionOrchestrator`) | Structured mission launch (`/pen-test-*` templates or `POST /api/missions`) | Multi-hour bounded assessment (`min_iterations: 50`, `max_iterations: 60`, default `6.0h`). Runs Phase 0 `TargetProfiler`, tracks 19 areas in `CoverageMatrix`, escalates `TECHNIQUE_TIERS`, logs `results.tsv`, learns typed negative constraints, and exports `report.md` + `report.sarif` + `handoff.json`. |

---

## 3. Core Architectural Invariants

1. **Loopback-Only Exposure:** `ServerConfig` validates at load time that `server.host` is loopback (`127.0.0.1` or `::1`). Non-loopback binds (e.g., `0.0.0.0`) are refused in code.
2. **Zero-Cloud LLM Boundary:** `LLMConfig` rejects any `llm.base_url` outside `http://127.0.0.1`, `http://localhost`, or `http://[::1]`.
3. **Code-Enforced Scope & Offensive-Mode Gate:** No subprocess, built-in probe, or container executes until `ScopeGuard.authorize()` verifies allowlist containment, offensive-mode policy, and irreversible-host-damage blocks. Every decision is hash-chained into `audit.jsonl`.
4. **Deterministic Dual-Proof Verification:** The LLM never self-certifies vulnerabilities. `DeterministicVerifier` validates structured tool outputs and artifact SHA256 hashes across **14 objective verifiers**:
   - **Tier A (`TIER_A`) — Demonstrated Impact (PoC, 9 verifiers):** `http_auth_bypass_diff`, `bola_cross_identity_diff`, `mass_assignment_readback`, `logic_abuse_readback`, `strix_poc_validated`, `sqli_data_read`, `db_direct_access`, `file_read_sha256`, `wifi_lease_connectivity`.
   - **Tier B (`TIER_B`) — Verified Exposure (5 verifiers):** `cve_kev_match`, `exposed_port_or_service`, `tls_crypto_weakness`, `secret_or_sast_match`, `account_posture_exposure`.
5. **Context Window as RAM:** Raw multi-kilobyte outputs stay on disk in `artifacts/` (hashed in `SHA256SUMS`). `ContextCompiler` rebuilds compact prompts from `program.md`, rolling `mission_brief`, `TargetProfile`, `CoverageMatrix` snapshot, top-K lessons, negative constraints, and open hypotheses within `<=60%` of the context window (`<=30%` under RAM pressure).
6. **Binary-Availability Efficiency Gate:** `ToolAdapter.binary_available()` checks native binaries and inner `cybersec-kali` executables before planning, ensuring zero iterations are wasted on missing binaries while built-in Python probes (`http_probe`, `surface_intel`, `side_door_probe`, `api_exhaustion`, `auth_fuzz`) are always ready.
7. **Self-Healing Startup Diagnostics & AI Onboarding:** On every launch, `StartupDiagnosticsAnalyzer` inspects the previous run in `events.jsonl` and proposes validated `config.yaml` patches. On a fresh host, `HostDoctor` + `OnboardingOrchestrator` guide AI-assisted setup and tool provisioning.
8. **Adjustable DEBUG/INFO Observability (`logging` config section):** every check, event, test, attack, and result is emitted as a structured record; records below `logging.level` are dropped at write time (no file growth, no UI fan-out). `INFO` covers normal runs (tool start/result with exit codes and durations, scope/RAM gate decisions, verifier outcomes, ratchet decisions, benchmark results); `DEBUG` adds tool argv/stdout excerpts and full LLM prompt/response detail. **Every LLM decision is always logged at BOTH levels** — a concise INFO summary (always written, mineable for harness improvement) paired with a full DEBUG detail record when enabled.

---

## 4. Operator Control Planes: Autonomy Slider & Offensive Capability Mode

### 3-Mode Autonomy Slider (`ApprovalGate`)

Adjustable at mission launch and live mid-session via the UI or `POST /api/missions/{id}/mode` (switching to a more permissive mode automatically approves waiting cards that no longer require manual sign-off):

```mermaid
flowchart LR
    Action["PlannedAction from HypothesisPlanner"] --> Scope{"ScopeGuard\nAllowed?"}
    Scope -- "No" --> Block["DENY + audit.jsonl +\nRecord Negative Constraint"]
    Scope -- "Yes" --> Mode{"Autonomy Mode"}

    Mode -- "interactive" --> AskAll["Pause & Show Inline Approval Card\n(Approve / Edit Args / Skip)"]
    Mode -- "semi-autonomous" --> Risk{"risk_level ==\nINTRUSIVE?"}
    Mode -- "autonomous" --> Exec["Execute via ToolRunner\n(Bounded by ScopeGuard + ResourceGuard)"]

    Risk -- "No (PASSIVE / LOW)" --> Exec
    Risk -- "Yes (INTRUSIVE)" --> SafeOther{"Other Safe\nHypotheses Open?"}
    SafeOther -- "Yes" --> Park["Emit Approval Card +\nPark Hypothesis (BLOCKED_APPROVAL)\n& Continue Safe Hypotheses"]
    SafeOther -- "No" --> AskAll

    AskAll -- "APPROVED / EDITED" --> Exec
    AskAll -- "SKIPPED" --> Discard["Mark Hypothesis DISCARDED"]
```

### Offensive Capability Modes (`ScopeGuard`)

Selected in the UI or `config.yaml` (`offensive.default_mode`):

| Mode | Third-Party Protected Domains | Active / Intrusive Probing | Destructive CLI Flags | Irreversible Host Patterns (`rm -rf`, `mkfs`, `dd`, `shutdown`) |
|---|---|---|---|---|
| `posture` (default) | Passive / local-only tools only | Allowed on allowlisted non-protected targets | Blocked | Always blocked |
| `aggressive` | Active probing allowed when explicitly allowlisted | Full active scan/fuzz/exploit on allowlisted targets | Blocked | Always blocked |
| `full-spectrum` | Active probing allowed when explicitly allowlisted | Full active scan/fuzz/exploit on allowlisted targets | Allowed with `written_authorization_ref` | Always blocked |

---

## 5. Hardware, Local LLM Lanes & Host RAM Protection

On RAM-constrained multi-GPU workstations running `llama-swap` (e.g., 60 GB host RAM with `qwen3.8-flash-next-uncensored` + `gemma-4-26b-a4b-pool`), `ResourceGuard` polls `/proc/meminfo` every 5 s using calibrated watermarks (`config.yaml`), recovery hysteresis (`2.0 GB`), and cooldown (`120 s`):

```mermaid
flowchart LR
    subgraph HostRAM["Host System RAM Budget (Polled Every 5s by ResourceGuard)"]
        LlamaSwap["llama-swap (:8080)\nPrimary: qwen3.8-flash-next-uncensored\nUtility: gemma-4-26b-a4b-pool"]
        HarnessProc["redloom Process (:8787)\nFastAPI + SQLite WAL + Context RAM"]
        Containers["Tool Containers (cgroup capped)\ncybersec-kali: --memory 4g --pids-limit 256\nHeavy / Sub-Harnesses: --memory 6g"]
    end

    Watcher["ResourceGuard (/proc/meminfo)"] -. "GREEN\nAvail >= 4.5 GB & Used < 92%" .-> Parallel["Parallel Lanes + 2 Concurrent Tools"]
    Watcher -. "YELLOW\nAvail < 4.5 GB or Used >= 92%" .-> Compact["Compact Context <=30% + Concurrency = 1"]
    Watcher -. "ORANGE\nAvail < 2.5 GB or Used >= 96.5%" .-> Single["Single-Model Mode (Pause Utility) + GC + Defer Heavy Tools"]
    Watcher -. "RED\nAvail < 0.45 GB or Used >= 99.4%" .-> Protect["Checkpoint + SIGTERM/SIGKILL Heaviest Child\n-> WAITING_RAM / PAUSED_LOW_RAM (Reports Top Memory Holders)"]
```

---

## 6. Localhost UI Workspace Architecture

The browser workspace (`harness/server/static/index.html`, `styles.css`, `app.js`) uses a locked CSS Grid with a draggable vertical splitter (persisted in `localStorage`) and fixed-layout tables to prevent width jitter during streaming:

- **Left Pane:** Session target pill (auto-detected from chat), extra allowlist input, 3-mode Autonomy Slider, Offensive Mode selector, quick templates, Pause/Resume/Stop controls, fixed-height live Activity & Heartbeat Bar, and smart-scrolling Chat stream with floating `Jump to latest` button.
- **Right Pane (6 Live Tabs):**
  1. **Live Architecture:** Interactive block diagram of every available tool/sub-harness highlighting the currently executing block + live chronological action plan.
  2. **Models:** Per-role `llama-swap` model dropdowns with live `/v1/models` discovery.
  3. **Hypotheses:** Priority-ordered hypothesis queue with layer, tier, status, and attempts.
  4. **Try Ledger:** Streaming table of executed tries, outcomes, info-gain scores, and Keep/Discard ratchet decisions.
  5. **Findings:** Incremental per-target dossier cards (`TargetDossierStore`) documenting identity, verified Tier A/B findings, observed signals, open ports/services, discovered endpoints, and tools used, with live search and Markdown export.
  6. **Event Log:** Filterable live operational stream backed by `events.jsonl` (honoring the `logging.level` DEBUG/INFO write-time filter) plus Startup Diagnostics banner with one-click backup-and-apply proposals.
