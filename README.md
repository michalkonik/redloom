# Bounties Hunter — Local Penetration Testing & Security Assessment Harness

A **localhost-served (`127.0.0.1` only), multi-hour, self-improving penetration testing and security assessment harness** powered strictly by local LLMs (`llama-swap`, zero cloud APIs).

```mermaid
flowchart LR
    Op["Operator Browser\n127.0.0.1:8787\nChat + / Slash Skills + Attach .md\n+ 3-Mode Autonomy (i) + 7 Live Tabs"] <--> CP["FastAPI Control Plane\nOperatorChatAgent (Socratic Intake + ReAct)\n+ MissionOrchestrator (Phase 0a/0b/0c + OODA)\n+ Karpathy Plan Ratchet + CoverageMatrix"]
    CP <--> LLM["Local llama-swap (:8080, 128 GB RAM)\n2x qwen3.8-flash-next-uncensored (#1 + #2)\nUp to 4 Parallel Agents (Quality-First)"]
    CP --> Policy["Hard Policy Boundary\nScopeGuard + Bounty Exclusions\n+ RateLimit + audit.jsonl"]
    Policy --> Exec["Execution Plane\nBuilt-in Python Probes\n+ Host Tools (~/.tools + PATH)\n+ cybersec-kali + Sub-Harnesses"]
    Exec --> Ver["Deterministic Verifiers\n9 Tier A (PoC) + 5 Tier B (Exposure)\n+ Bounty Qualification Engine"]
    Ver --> Out["Private GitHub Vault & Reports\nbounties/BP-XXXX + profiles/BP-XXXX-APP-NN\n+ reports/BP-XXXX-RPT-NN + plan_results.tsv"]
    CP <--> Guard["ResourceGuard (RAM Watchdog)\n& StartupDiagnostics (events.jsonl)"]
```

## Documentation

| Document | Scope |
|---|---|
| **[High-Level Architecture](docs/architecture-high-level.md)** | System context, dual-engine design (`OperatorChatAgent` + `MissionOrchestrator`), trust boundaries, 3-mode Autonomy Slider, Offensive Capability Modes, hardware/RAM topology, and 6-tab UI architecture. |
| **[Low-Level Architecture](docs/architecture-low-level.md)** | Mission state machine, Phase 0 profiling + outer/inner OODA sequence, Keep/Discard Learning Ratchet, `ResourceGuard` transitions, Startup Diagnostics & Event Log flow, AI onboarding sequence, SQLite ER schema, REST/WS API map, and full module inventory. |
| **[Tools & Sub-Harnesses Reference](docs/tools-and-subharnesses.md)** | Complete inventory of built-in Python probes, first-class tool adapters, orchestrated secondary harnesses (`strixctl`, `shannon`, `stride_gpt`, `vulnhuntr`, `hexstrike_mcp`, `promptfoo`, `garak`), host-wide auto-discovery (70+ binaries), `cybersec-kali` containerization, and 19-area coverage mapping. |
| **[Deep Iterative Assessment Loop](docs/deep-iterative-loop-plan.md)** | Bounded 50–60 iteration Karpathy-style campaign engine: Phase 0 `TargetProfiler`, 19-area `CoverageMatrix`, escalating `TECHNIQUE_TIERS`, `results.tsv` ledger, typed negative constraints, and strategy escalation. |
| **[Tier-1 Attack Probes](docs/tier1-2026-ai-attacks.md)** | Built-in zero-dependency probes for surface exposure (CT logs, CDN origin bypass, BaaS key/GraphQL mining), side-door portals, and unbounded API/token exhaustion, plus the `binary_available()` efficiency gate. |
| **[Tier-2 Authenticated Logic Abuse & BOLA](docs/tier2-auth-fuzzing.md)** | Built-in `auth_fuzz` probes for two-identity bootstrap, GET-only BOLA differential oracle, mass assignment with read-back & restore, and coupon/checkout logic tampering. |
| **[Strix Sub-Harness Orchestration](docs/strix-orchestration.md)** | Detached `strixctl` control plane (`start` / `status` / `collect` / `stop`), wall-clock capping, local `llama-swap` routing, and strict Tier A `strix_poc_validated` ingestion. |
| **[Operations, Onboarding & Event Log Reference](docs/operations-and-onboarding.md)** | New-machine setup, previous-run diagnostics & automatic `config.yaml` tuning table, 14-verifier Dual-Proof matrix, configuration reference, and Docker dress-rehearsal lab. |
| **[Agent Strategy Rules (`program.md`)](program.md)** | Living Karpathy-style Markdown brain: financial bounty reward North Star, Dual-Proof standard, Offensive Capability Modes, and bounded campaign discipline. |
| **[Dynamic Playbooks (`playbooks/`)](playbooks/)** | Human-editable, hot-reloaded Markdown playbooks (`bounty-strategy.md`, `tool-selection.md`, `finding-chaining.md`, `bounty-reporting.md`, `chat-routing.md`, `operator-interview.md`, `bounty-understanding.md`) dynamically loaded via `MarkdownBrain`. |
| **[Future Development Plans](docs/plans/)** | Threat assessment architecture roadmap and security bounty portal directory. |

## Core Capabilities

1. **Karpathy Living Markdown Brain & LLM-First Tool/Chaining Reasoning (`markdown_brain.py`):**
   - Separates the **thin deterministic Python kernel** (`ScopeGuard`, `ResourceGuard`, `ToolRunner`, `DeterministicVerifier`, `ResultsLedger`, Vault sync) from the **living, hot-reloaded Markdown brain** (`program.md`, `playbooks/*.md`, `skills/*/SKILL.md`). Edit any `.md` playbook and the AI agent adopts it immediately on the next turn without restarting.
   - Injects a **Live Accessible Tool & Secondary Harness Capability Catalog** (`build_live_tool_catalog()` + `GET /api/brain`) so the AI reasons over every READY built-in probe, installed CLI tool, and secondary harness (`strix`, `shannon`, `stride_gpt`, `vulnhuntr`, etc.) to select the optimal tool and chain previous findings (`synthesize_chaining_followups()`) toward qualifying financial bounty rewards.
2. **Bounty-Driven Pre-Execution Pipeline & Karpathy Iterative Planning Ratchet:**
   - **Phase 0a — Intelligence & Guardrail Intake (`bounty_planner.py`):** Consolidates the linked `BP-XXXX` bounty brief, any operator-attached `.md` policy/instruction file, existing vault profiles, and operator test accounts; enforces out-of-scope exclusions in `ScopeGuard` and records `BOUNTY_PROHIBITED` constraints *before* any probe runs.
   - **Phase 0b — Initial Target Profiling (`TargetProfiler` + `ProfileLibrary`):** Profiles the target architecture/tech stack and creates/updates the initial permanent target `.md` profile (`profiles/BP-XXXX-APP-NN-<slug>.md`) in the private vault.
   - **Phase 0c — Karpathy Keep/Discard Planning Ratchet (`BountyPlanRefiner`):** Iterates over the assessment plan and tool/secondary-harness selection (`planning_iterations: 3`, logged in `plan_results.tsv` via `ResultsLedger`) using a deterministic 6-axis objective rubric (policy compliance, qualifying reward alignment, host tool realism, test-account/WAF leverage, secondary harness staging, breadth). Strictly higher-scoring mutations are kept (`KEEP`); regressions are discarded (`DISCARD`) so execution begins only with a top-quality, reward-optimized plan.
2. **Private GitHub Vault (`michalkonik/bounties-hunter-vault`) & Submission-Ready Qualifying Reports:**
   - **Bug Bounty Program Briefs (`/create-bounty-document <url>`, `bounties/BP-XXXX-<slug>.md`):** Fetches and documents scope, qualifying reward matrices, non-qualifying exclusions, and legal/disqualification guardrails; `/add-bounty-account` attaches operator test accounts directly to the brief.
   - **Incremental Target Profiles (`profiles/BP-XXXX-APP-NN-<slug>.md`):** Unambiguously linked to `BP-XXXX`, incremented after every counted iteration, viewable and re-testable from the **Profiled Applications** tab.
   - **Submission-Ready Qualifying Finding Reports (`bounty_reports.py`, `reports/BP-XXXX-RPT-NN-<slug>.md`):** Whenever a verified finding qualifies for a bounty reward, the harness automatically evaluates policy compliance, argues why it qualifies against the program's published criteria and reward tier, writes a vendor/triager-ready `.md` report with safe reproduction steps and remediation, commits & pushes it to the private vault, and exposes one-click **Copy .md** / **Download .md** in the UI.
3. **Dual Execution Engines — Conversational ReAct + Multi-Hour Campaign Loop:**
   - **`OperatorChatAgent`:** Interactive Reason → Act → Observe loop (`chat_max_iterations: 30`) for host/tool Q&A, LAN/WiFi device discovery, `BP-XXXX` / `APP-NN` ID resolution, file attachments, and targeted live investigations.
   - **`MissionOrchestrator`:** Bounded Karpathy-style deep assessment loop (`min_iterations: 50`, `max_iterations: 60`, up to `6.0h` default) with a **19-area / 17-layer `CoverageMatrix`**, escalating `TECHNIQUE_TIERS`, cross-seeding follow-up synthesis, and strategy escalation when layers stagnate.
2. **Built-in Zero-Dependency Probes + Full Host Tool & Sub-Harness Orchestration:**
   - **Always-available Python probes** (`http_probe`, `surface_intel`, `side_door_probe`, `api_exhaustion`, `auth_fuzz`) ensure campaigns never stall when optional binaries are absent.
   - **Detached Strix orchestration (`strixctl`)** runs multi-agent Docker-sandboxed deep exploitation outside the 120 s one-shot tool timeout, alongside sub-harness adapters for `shannon`, `stride_gpt`, `vulnhuntr`, `hexstrike_mcp`, `promptfoo`, and `garak`.
   - **Host-wide auto-discovery (`tool_discovery.py`)** automatically registers 70+ installed security binaries from `~/.tools/bin`, `~/.tools/venvs/*/bin`, and `PATH`, while `ToolAdapter.binary_available()` prevents wasted iterations on missing tools.
3. **Localhost Chat UI (`127.0.0.1:8787`), `/` Auto-Discovered Skills, Socratic Pre-Mission Interview & Live Panels:**
   - Strictly loopback-bound (non-loopback binds are refused in code), with a resizable split workspace, `/` slash-command skill autocomplete (`GET /api/skills`), `(i)` Autonomy Mode info popup, and 7 live panels: **Live Architecture**, **Models** (dual-`qwen3.8` parallel capacity + per-role assignment), **Hypotheses**, **Try Ledger**, **Findings**, **Profiled Applications**, and **Event Log**.
   - Defaults to **`autonomous`** mode with live mid-session switching across `interactive`, `semi-autonomous`, and `autonomous`. Even in `autonomous` mode, new engagements run a progressive **Socratic Impact-Framed Interview** (`REQ-*` / `CON-*` / `ASM-*` / `OQ-*` ledger + Qualitative Convergence Gate + Mission Handoff Contract) whenever critical goals, credentials, or exclusions are missing.
   - `/create-bounty-document` supports headless SPA DOM rendering (e.g. `hack.cert.pl`) and appends a structured **Program Understanding Audit** flagging any missing policy boundaries explicitly as `Unverified from provided context`.
4. **Hard Code-Enforced Security Boundary (`ScopeGuard` + `AuditLogger`):**
   - Validates every invocation against allowlisted IPv4/IPv6/CIDRs, domains, URLs, SSIDs, and local paths before execution; enforces offensive-mode policy, irreversible-host-damage blocks, and token-bucket rate limiting (default + stealth profiles).
   - Appends every allow/deny decision to a SHA256 hash-chained `audit.jsonl`.
5. **Dual-Proof Verification & Keep/Discard Learning Ratchet:**
   - **14 deterministic verifiers** (9 Tier A PoC verifiers + 5 Tier B Verified Exposure verifiers) backed by `SHA256SUMS` evidence artifacts — zero LLM self-grading.
   - Logs every counted iteration to `mission.db`, `tries.jsonl`, and `results.tsv`, derives typed negative constraints (`WAF_LIMIT`, `BAD_FLAG`, `TIMEOUT_SCOPE`, `AUTH_WALL`, `DEAD_VECTOR`, `SCOPE_BOUNDARY`), and promotes anonymized technique priors to `~/.tools/playbook_memory.db`.
6. **Host RAM Watchdog (`ResourceGuard`) & Self-Healing Startup Diagnostics:**
   - Polls `/proc/meminfo` (`psutil`) every 5 s across `GREEN` / `YELLOW` / `ORANGE` / `RED` watermarks with recovery hysteresis and cooldown, protecting `llama-swap` and the host from OOM kills while reporting top memory holders on `WAITING_RAM` / `PAUSED_LOW_RAM`.
   - `StartupDiagnosticsAnalyzer` inspects the previous run in `events.jsonl` on every launch and proposes validated `config.yaml` fixes (with automatic timestamped backups).
7. **AI-Orchestrated First-Run Setup (`harness setup` / UI Setup Wizard):**
   - `HostDoctor` probes OS, CPU, RAM, disk, GPUs, WiFi monitor mode, Docker/`cybersec-kali`, local LLM endpoints, and 39 curated tools; `OnboardingOrchestrator` uses the operator's local AI model to generate a host-calibrated setup plan and troubleshoot failed install steps.

## Quick Start

```bash
# 1. Create virtual environment & install harness
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# 2. Diagnose host machine hardware, local LLMs, and installed tools
.venv/bin/harness doctor

# 3. Run AI-orchestrated first-run setup & tool provisioning wizard
.venv/bin/harness setup

# 4. Launch localhost Chat UI (http://127.0.0.1:8787)
.venv/bin/harness serve

# 5. Inspect previous-run startup diagnostics & proposed config fixes
.venv/bin/harness diagnostics
```

## Local Lab & Verification

```bash
# Provision curated tools into ~/.tools/ and build cybersec-kali
bash scripts/provision_tools.sh

# Start isolated 127.0.0.1-only lab targets (DVWA, OWASP Juice Shop, Postgres, Redis)
docker compose -f docker/lab/docker-compose.yml up -d

# Solo-test installed tools -> ~/.tools/versions.txt
python3 scripts/solo_test_tools.py

# Run full test suite (unit, API, deep loop, Karpathy planning ratchet, bounty reports, Tier-1/Tier-2, Strix, dress rehearsal)
.venv/bin/python3 -m pytest -v
```
