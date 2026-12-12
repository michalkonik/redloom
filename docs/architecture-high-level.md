# High-Level Architecture — Bounties Hunter

This document describes the system context, trust boundaries, local LLM routing topology, host RAM protection model, and 3-mode operator autonomy design of **Bounties Hunter**.

---

## 1. System Context & Trust Boundaries

Every component runs strictly on the local workstation (`127.0.0.1`). Zero data, telemetry, prompts, or tool outputs leave the host for cloud LLM APIs.

```mermaid
flowchart TB
    Browser["Operator Browser UI (http://127.0.0.1:8787)<br/>Chat Prompt, 3-Mode Autonomy Slider, Approval Cards,<br/>Model Selector, Event Log, Startup Diagnostics & Setup Wizard"]

    subgraph ControlPlane["Local Control Plane (FastAPI + Python Async Runtime)"]
        API["REST / WebSocket / SSE API (harness/server/app.py)"]
        Onb["AI First-Run Onboarding & HostDoctor<br/>(host_doctor.py + onboarding.py)"]
        Diag["EventLog & StartupDiagnosticsAnalyzer<br/>(event_log.py + startup_diagnostics.py)"]
        Orch["MissionOrchestrator (Outer Multi-Hour OODA Loop)"]
        Planner["HypothesisPlanner (program.md + Priors + Lessons)"]
        Learner["LearningRatchet (Keep/Discard + Lesson Distiller)"]
        Runner["ToolRunner (Inner 1..3 Retry + Anti-Loop)"]
        Memory["ContextCompiler & MissionStore (Context Window as RAM)"]
        ResGuard["ResourceGuard (Host RAM / OOM Watchdog)"]
        Gate["ApprovalGate (interactive / semi-autonomous / autonomous)"]
        Verifier["DeterministicVerifier (Tier A PoC / Tier B Exposure)"]
    end

    subgraph LLMPlane["Local LLM Plane (llama-swap on 127.0.0.1:8080 — Zero Cloud)"]
        Router["LlamaSwapRouter (/v1/models Discovery + Refusal Fallback)"]
        Primary["Primary Uncensored Lane<br/>qwen3.8-flash-next-uncensored<br/>(Orchestrator, Strix, Shannon, STRIDE GPT, Vulnhuntr)"]
        Utility["Parallel Utility / Compaction Lane<br/>gemma-4-26b-a4b-pool<br/>(Lesson Distillation, Benign Parsing, Summaries)"]
    end

    subgraph PolicyPlane["Hard Security Boundary (Code-Enforced Before Any Binary)"]
        Scope["ScopeGuard (IPv4/IPv6/CIDR/Domain/URL/SSID Allowlist,<br/>Offensive Mode Policy: posture/aggressive/full-spectrum,<br/>Irreversible-Host-Damage Blocker)"]
        Rate["TokenBucketRateLimiter (Default + Stealth Profile)"]
        Audit["Append-Only Hash-Chained Audit Log (audit.jsonl)"]
    end

    subgraph ExecPlane["Isolated Execution Plane (Cgroup-Capped)"]
        Native["Native Tools (~/.tools/bin & ~/.tools/venvs)"]
        Kali["cybersec-kali Container (--memory 4g --pids-limit 256)"]
        SubAgents["Sub-Harnesses (Strix, Shannon, STRIDE GPT, Vulnhuntr, HexStrike)"]
    end

    subgraph Storage["Persistent State, Telemetry & Handoff"]
        MissionDB[("mission.db (SQLite WAL)<br/>hypotheses, tries, lessons, findings, approvals, checkpoints")]
        PlaybookDB[("playbook_memory.db (SQLite)<br/>Anonymized Cross-Mission Technique Priors")]
        EventsLog["events.jsonl (Cross-Run Structured Event Log)"]
        Artifacts["artifacts/ + SHA256SUMS + tries.jsonl"]
        Reports["Handoff Reports (report.md, report.sarif, handoff.json)"]
    end

    Browser <--> API
    API <--> Onb
    API <--> Diag
    API <--> Orch
    API <--> Gate
    Orch <--> Planner
    Orch <--> Runner
    Orch <--> Learner
    Orch <--> Memory
    Orch <--> ResGuard
    Orch <--> Gate
    Orch --> Verifier
    Orch --> Reports
    Planner <--> Router
    Learner <--> Router
    Onb <--> Router
    Router --> Primary
    Router --> Utility
    ResGuard --> Memory
    ResGuard --> Router
    ResGuard --> Runner
    Runner --> Scope
    Scope --> Rate
    Rate --> Audit
    Audit --> Native
    Audit --> Kali
    Audit --> SubAgents
    Runner --> Artifacts
    Orch <--> MissionDB
    Learner <--> MissionDB
    Learner <--> PlaybookDB
    Diag <--> EventsLog
    Orch --> EventsLog
    ResGuard --> EventsLog
    Router --> EventsLog
```

---

## 2. Core Architectural Invariants

1. **Loopback-Only Exposure:** `ServerConfig` validates at load time that `server.host` is loopback (`127.0.0.1` or `::1`). Non-loopback addresses such as `0.0.0.0` are rejected in code.
2. **Zero-Cloud LLM Boundary:** `LLMConfig` rejects any `llm.base_url` outside `http://127.0.0.1`, `http://localhost`, or `http://[::1]`.
3. **Code-Enforced Scope & Safety Gate:** No subprocess or container runs until `ScopeGuard.authorize()` verifies allowlist containment, the operator's offensive mode stance (third-party active probing needs `offensive_mode` + recorded `written_authorization_ref`; destructive flags need full-spectrum opt-in), and the irreversible-host-damage blocklist. Every allow and deny decision is hash-chained into `audit.jsonl`.
4. **Deterministic Dual-Proof Verification:** The LLM never self-certifies vulnerabilities. `DeterministicVerifier` validates structured tool outputs and artifact hashes into:
   - **Tier A (`TIER_A`) — Demonstrated Impact (PoC):** HTTP auth-bypass/IDOR diff, confirmed SQLi banner/row read, direct DB banner read, benign marker file SHA256, or WiFi lease + connectivity proof.
   - **Tier B (`TIER_B`) — Verified Critical/High Exposure:** Exact CVE/KEV match, high-risk exposed port, weak TLS protocol/cipher, SAST/secret rule match, or account takeover posture gap.
5. **Context Window as RAM:** Raw multi-kilobyte tool logs are never pasted into prompts. Raw outputs live on disk in `artifacts/` with hashes in `SHA256SUMS`; `ContextCompiler` rebuilds a compact prompt from `program.md`, rolling `mission_brief`, top-K `lessons`, tool efficiency stats, assets, and open hypotheses within `<=60%` of the context window (`<=30%` under RAM pressure).
6. **Self-Healing Startup Diagnostics & Onboarding:** On every launch, `StartupDiagnosticsAnalyzer` inspects the previous run in `events.jsonl` and proposes `config.yaml` updates for RAM/LLM/tool errors. On a fresh host, `HostDoctor` + `OnboardingOrchestrator` guide the operator through AI-orchestrated tool setup and host-calibrated configuration.

---

## 3. 3-Mode Autonomy Slider

The operator selects an autonomy level at mission launch and can adjust it live mid-mission via the localhost UI or REST API (`POST /api/missions/{id}/mode`):

```mermaid
flowchart LR
    Action["PlannedAction from HypothesisPlanner"] --> Scope{"ScopeGuard\nAllowed?"}
    Scope -- "No" --> Block["DENY + audit.jsonl +\nRecord Negative Lesson"]
    Scope -- "Yes" --> Mode{"Autonomy Mode"}

    Mode -- "interactive" --> AskAll["Pause & Show Inline Approval Card\n(Approve / Edit Args / Skip)"]
    Mode -- "semi-autonomous" --> Risk{"risk_level ==\nINTRUSIVE?"}
    Mode -- "autonomous" --> Exec["Execute via ToolRunner\n(Still Bounded by ScopeGuard + ResourceGuard)"]

    Risk -- "No (PASSIVE / LOW)" --> Exec
    Risk -- "Yes (INTRUSIVE)" --> SafeOther{"Other Safe\nHypotheses Open?"}
    SafeOther -- "Yes" --> Park["Emit Approval Card +\nPark Hypothesis (BLOCKED_APPROVAL)\n& Continue Safe Hypotheses"]
    SafeOther -- "No" --> AskAll

    AskAll -- "APPROVED / EDITED" --> Exec
    AskAll -- "SKIPPED" --> Discard["Mark Hypothesis DISCARDED"]
```

---

## 4. Hardware & Local LLM Lane Topology

On RAM-constrained multi-GPU workstations (e.g., 60 GB usable host RAM with `llama-swap` managing `qwen3.8-flash-next-uncensored` + `gemma-4-26b-a4b-pool`), host RAM is the primary bottleneck:

```mermaid
flowchart LR
    subgraph HostRAM["Host System RAM Budget (Monitored Every 5s by ResourceGuard)"]
        LlamaSwap["llama-swap (:8080)\nPrimary: qwen3.8-flash-next-uncensored\nUtility: gemma-4-26b-a4b-pool"]
        HarnessProc["bounties-hunter Process (:8787)\nSQLite WAL + FastAPI + Context RAM"]
        Containers["Tool Containers (cgroup capped)\ncybersec-kali: --memory 4g --pids-limit 256\nSub-Harnesses: --memory 6g"]
    end

    Watcher["ResourceGuard (/proc/meminfo)"] -. "GREEN (>=12 GB free)" .-> Parallel["Parallel Lanes + 2 Concurrent Tools"]
    Watcher -. "YELLOW (<12 GB free)" .-> Compact["Compact Context <=30% + Concurrency=1"]
    Watcher -. "ORANGE (<8 GB free)" .-> Single["Single-Model Mode (Pause gemma) + GC + Defer Heavy Tools"]
    Watcher -. "RED (<5 GB free)" .-> Protect["Checkpoint + SIGTERM/SIGKILL Heaviest Child\n-> PAUSED_LOW_RAM (Protects llama-swap & Host)"]
```
