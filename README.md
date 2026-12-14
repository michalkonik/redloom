# RedLoom

[![License: Source-Available + Commercial](https://img.shields.io/badge/License-PolyForm%20Noncommercial%20%2B%20Commercial-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![LLM: Local Only](https://img.shields.io/badge/LLM-Local%20Only%20(127.0.0.1)-22c55e.svg)](SECURITY.md)
[![UI: Loopback Only](https://img.shields.io/badge/UI-127.0.0.1%20Loopback%20Only-0284c7.svg)](SECURITY.md)

**RedLoom** is a source-available, localhost-served (`127.0.0.1` only), multi-hour, self-improving penetration testing and security assessment harness powered strictly by local LLMs (`llama-swap`, Ollama, vLLM, or LM Studio — zero cloud APIs).

> **Authorized Use Only:** Use RedLoom only against systems you own, isolated local benchmark labs (`127.0.0.1`), or targets covered by explicit written authorization or bug bounty scope rules. See [SECURITY.md](SECURITY.md) for safety invariants and vulnerability reporting.
>
> **Licensing:** Free for personal, hobbyist, and non-commercial use under the [PolyForm Noncommercial License 1.0.0](LICENSE). **Commercial usage requires a paid Commercial License** — contact **Firehorse** at [www.firehorse.it](https://www.firehorse.it) (see [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)).

## Architecture Overview

```mermaid
flowchart LR
    Op["Operator Browser\n127.0.0.1:8787\nChat + / Slash Skills + Attach .md\n+ 3-Mode Autonomy + Live Tabs"] <--> CP["FastAPI Control Plane\nOperatorChatAgent (Socratic Intake + ReAct)\n+ MissionOrchestrator (Phase 0a/0b/0c + OODA)\n+ Karpathy Plan Ratchet + CoverageMatrix"]
    CP <--> LLM["Local OpenAI-Compatible LLM\n(llama-swap / Ollama / vLLM / LM Studio)\nLoopback 127.0.0.1 — Zero Cloud APIs"]
    CP --> Policy["Hard Policy Boundary\nScopeGuard + Bounty Exclusions\n+ RateLimit + audit.jsonl"]
    Policy --> Exec["Execution Plane\nBuilt-in Python Probes\n+ Verified Host Tools (~/.tools + PATH)\n+ cybersec-kali + Sub-Harnesses"]
    Exec --> Ver["Deterministic Verifiers\n9 Tier A (PoC) + 5 Tier B (Exposure)\n+ Bounty Qualification Engine"]
    Ver --> Out["Optional Private GitHub Vault & Reports\nbounties/BP-XXXX + profiles/BP-XXXX-APP-NN\n+ reports/BP-XXXX-RPT-NN + plan_results.tsv"]
    CP <--> Guard["ResourceGuard (RAM Watchdog)\nHostDoctor (3-State Probes)\n& StartupDiagnostics (events.jsonl)"]
```

## Core Capabilities

1. **Karpathy Living Markdown Brain & LLM-First Reasoning (`markdown_brain.py`):**
   - Separates the **thin deterministic Python kernel** (`ScopeGuard`, `ResourceGuard`, `ToolRunner`, `DeterministicVerifier`, `ResultsLedger`, Vault sync) from the **living, hot-reloaded Markdown brain** (`program.md`, `playbooks/*.md`, `skills/*/SKILL.md`). Edit any `.md` playbook and the agent adopts it immediately on the next turn without restarting.
   - Injects a **Live Accessible Tool & Secondary Harness Catalog** (`build_live_tool_catalog()` + `GET /api/brain`) so the agent reasons over every verified `READY` built-in probe, installed CLI tool, and secondary harness (`strix`, `shannon`, `stride_gpt`, `vulnhuntr`, etc.) to select the optimal tool and chain findings (`synthesize_chaining_followups()`).
2. **Active 3-State Host Tool Health Verification (`host_doctor.py`, `tool_discovery.py`):**
   - Actively probes every tool and secondary harness executable (`--version` / `--help` with a 5 s timeout, cached per process with explicit refresh via `harness doctor --refresh`, `POST /api/doctor/refresh`, and `GET /api/architecture?refresh=true`).
   - Classifies every tool into **`READY`** (probe passed), **`BROKEN`** (venv/repo/binary exists but missing entrypoint or runtime probe failed, with exact diagnostic error), or **`MISSING`** — eliminating false `READY` states on empty virtualenvs or unbuilt source checkouts and surfacing `BROKEN` diagnostics distinctly in CLI JSON and the Live Architecture UI.
3. **Bounty-Driven Pre-Execution Pipeline & Karpathy Planning Ratchet:**
   - **Phase 0a — Intelligence & Guardrail Intake (`bounty_planner.py`):** Consolidates the linked `BP-XXXX` bounty brief, attached `.md` policies, existing vault profiles, and test accounts; enforces out-of-scope exclusions in `ScopeGuard` before any probe runs.
   - **Phase 0b — Initial Target Profiling (`TargetProfiler` + `ProfileLibrary`):** Profiles target architecture/tech stack and creates/updates the incremental target `.md` profile (`profiles/BP-XXXX-APP-NN-<slug>.md`).
   - **Phase 0c — Keep/Discard Planning Ratchet (`BountyPlanRefiner`):** Iterates over the assessment plan (`planning_iterations: 3`, logged in `plan_results.tsv`) against a deterministic 6-axis objective rubric, keeping strictly higher-scoring plans and discarding regressions.
4. **Optional Private Vault & Submission-Ready Qualifying Reports:**
   - **Bug Bounty Program Briefs (`/create-bounty-document <url>`):** Documents scope, qualifying reward matrices, exclusions, and guardrails (`bounties/BP-XXXX-<slug>.md`), with headless SPA DOM support and a structured Program Understanding Audit.
   - **Submission-Ready Qualifying Reports (`bounty_reports.py`):** Evaluates verified findings against program rules, writes vendor/triager-ready `.md` reports with safe reproduction steps and remediation (`reports/BP-XXXX-RPT-NN-<slug>.md`), and exposes one-click **Copy .md** / **Download .md** in the UI.
5. **Dual Execution Engines — Conversational ReAct + Multi-Hour Campaign Loop:**
   - **`OperatorChatAgent`:** Interactive Reason → Act → Observe loop (`chat_max_iterations: 30`) for host/tool Q&A, LAN/WiFi device discovery, `BP-XXXX` / `APP-NN` resolution, file attachments, and targeted live investigations.
   - **`MissionOrchestrator`:** Bounded deep assessment loop (`min_iterations: 50`, `max_iterations: 60`, up to `6.0h` default) with a **19-area / 17-layer `CoverageMatrix`**, escalating `TECHNIQUE_TIERS`, and cross-seeding follow-up synthesis.
6. **Built-in Zero-Dependency Probes, Auto-Discovery & Secondary Harnesses:**
   - **Always-available Python probes** (`http_probe`, `surface_intel`, `side_door_probe`, `api_exhaustion`, `auth_fuzz`, `deep_profiler`) ensure campaigns never stall when optional binaries are absent.
   - **Detached Strix orchestration (`strixctl`)** plus adapters for `shannon`, `stride_gpt`, `vulnhuntr`, `hexstrike_mcp`, `promptfoo`, and `garak`.
   - **Verified host-wide auto-discovery (`tool_discovery.py`)** scans `~/.tools/bin`, `~/.tools/venvs/*/bin`, and `PATH` and registers only actively verified runnable security binaries into `AdapterRegistry`.
7. **Localhost Chat UI (`127.0.0.1:8787`), `/` Skills & Live Panels:**
   - Strictly loopback-bound (non-loopback binds are refused in code), featuring `/` slash-command skill autocomplete (`GET /api/skills`), live 3-mode autonomy switching (`interactive`, `semi-autonomous`, `autonomous`), Socratic pre-mission intake, and live panels (**Live Architecture**, **Attack Types**, **Models**, **Hypotheses**, **Try Ledger**, **Findings**, **Profiled Applications**, **Event Log**).
8. **Hard Security Boundary (`ScopeGuard` + `AuditLogger`) & Dual-Proof Verification:**
   - Validates every target against allowlisted IPv4/IPv6/CIDRs, domains, URLs, SSIDs, and local paths; records every allow/deny decision to a SHA-256 hash-chained `audit.jsonl`.
   - **14 deterministic verifiers** (9 Tier A PoC + 5 Tier B Verified Exposure) backed by `SHA256SUMS` evidence artifacts — zero LLM self-grading.
9. **Host RAM Watchdog (`ResourceGuard`), Startup Diagnostics & Local Benchmark Lab:**
   - `ResourceGuard` monitors `/proc/meminfo` across `GREEN`/`YELLOW`/`ORANGE`/`RED` watermarks with hysteresis to protect the host and local LLM server from OOM kills.
   - `StartupDiagnosticsAnalyzer` inspects the previous run in `events.jsonl` and proposes validated `config.yaml` fixes with automatic timestamped backups.
   - Adjustable `logging.level` (`INFO` normal / `DEBUG` tuning) with write-time filtering; every tool run, verifier outcome, scope/RAM decision, and LLM decision is a structured `events.jsonl` record (LLM decisions always logged as concise INFO summaries plus optional DEBUG detail for offline harness mining).
   - `harness bench` evaluates empirical recall, false-positive rate (`0%` target), and TTFB against loopback-only `OWASP crAPI`, `OWASP Juice Shop`, and XBOW validation targets (`benchmarks/scoreboard.tsv`).

## Prerequisites

- **OS:** Linux (recommended) or macOS with Python 3.11+
- **Local LLM Server:** An OpenAI-compatible inference server running on `127.0.0.1` (e.g., `llama-swap`, Ollama, vLLM, or LM Studio)
- **Optional:** Docker (for `cybersec-kali` containerized tools, Strix sandboxes, and the local benchmark lab), Go 1.22+, and `uv` (for provisioning optional external tools into `~/.tools/`)

## Quick Start

```bash
# 1. Clone and install in a virtual environment
git clone https://github.com/michalkonik/redloom.git
cd redloom
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# 2. Diagnose host hardware, local LLMs, and actively verify tool health (READY / BROKEN / MISSING)
.venv/bin/harness doctor
.venv/bin/harness doctor --json

# 3. Run AI-orchestrated first-run setup & host-calibrated config wizard
.venv/bin/harness setup

# 4. Launch localhost Chat UI (http://127.0.0.1:8787)
.venv/bin/harness serve

# 5. Inspect previous-run startup diagnostics & proposed config fixes
.venv/bin/harness diagnostics
```

## Harness logs

The default runtime directory is `~/.tools`, set by `paths.tools_root` in `config.yaml`. The server falls back to `.runtime/` inside the repository if the configured directory is unwritable.

| Default path | What to look for |
|---|---|
| `~/.tools/logs/events.jsonl` | Structured events across harness runs. Use `run_id` for startup and shutdown diagnostics and `mission_id` for a specific session. |
| `~/.tools/missions/<mission_id>/audit.jsonl` | Mission policy and audit decisions. |
| `~/.tools/missions/<mission_id>/tries.jsonl` | Recorded tool attempts and outcomes. |
| `~/.tools/missions/<mission_id>/proxy_capture.log` | Proxy process output, when capture was used. |
| `~/.tools/missions/<mission_id>/artifacts/` | Per-attempt tool output, including `step*_att*_*.log` files. |
| `~/.tools/missions/<mission_id>/mission.db` | SQLite state, including saved mission chat. |

For troubleshooting, give the development agent the actual runtime path, the approximate timestamp, and the relevant `run_id` or `mission_id`. On the default configuration, these commands locate the latest harness run and filter events for a session.

```bash
jq -r 'select(.event_code == "RUN_STARTED") | [.timestamp, .run_id] | @tsv' ~/.tools/logs/events.jsonl | tail -1
jq --arg mission 'm-01234567' 'select(.mission_id == $mission)' ~/.tools/logs/events.jsonl
```

In chat, **Past sessions** opens saved transcripts from previous harness runs. Session labels include the program ID and local start time when the program ID was recorded. Removing an archive deletes its local mission directory and its mission-tagged records from `events.jsonl`.

## Local Benchmark Lab & Verification

Run the test suite and verify against isolated `127.0.0.1`-only benchmark targets:

```bash
# Provision optional curated tools into ~/.tools/ and build cybersec-kali
bash scripts/provision_tools.sh

# Start loopback-only benchmark lab (OWASP crAPI & OWASP Juice Shop on 127.0.0.1)
./scripts/bench_up.sh quick

# Validate benchmark catalog and run empirical scoring -> benchmarks/scoreboard.tsv
.venv/bin/harness bench --suite quick --dry-run

# Stop benchmark containers and free RAM
./scripts/bench_down.sh

# Run full pytest suite
.venv/bin/pytest -v
```

## Documentation

| Document | Scope |
|---|---|
| **[High-Level Architecture](docs/architecture-high-level.md)** | System context, dual-engine design (`OperatorChatAgent` + `MissionOrchestrator`), trust boundaries, 3-mode Autonomy Slider, Offensive Capability Modes, and UI architecture. |
| **[Low-Level Architecture](docs/architecture-low-level.md)** | Mission state machine, Phase 0 profiling + OODA sequence, Keep/Discard Learning Ratchet, `ResourceGuard`, Startup Diagnostics, SQLite ER schema, REST/WS API map, and module inventory. |
| **[Tools & Sub-Harnesses Reference](docs/tools-and-subharnesses.md)** | Built-in Python probes, first-class adapters, orchestrated secondary harnesses, active 3-state health verification, verified host-wide auto-discovery, `cybersec-kali` containerization, and 19-area coverage mapping. |
| **[Operations, Onboarding & Event Log Reference](docs/operations-and-onboarding.md)** | New-machine setup, `HostDoctor` 3-state diagnostics & refresh endpoints, DEBUG/INFO log levels & LLM decision ledger, previous-run `config.yaml` tuning, 14-verifier Dual-Proof matrix, and persistent mission artifacts. |
| **[Deep Iterative Assessment Loop](docs/deep-iterative-loop-plan.md)** | Bounded 50–60 iteration Karpathy-style campaign engine: Phase 0 `TargetProfiler`, 19-area `CoverageMatrix`, escalating `TECHNIQUE_TIERS`, `results.tsv`, and typed negative constraints. |
| **[Tier-1 Attack Probes](docs/tier1-2026-ai-attacks.md)** | Built-in zero-dependency probes for surface exposure, side-door portals, and unbounded API/token exhaustion. |
| **[Tier-2 Authenticated Logic Abuse & BOLA](docs/tier2-auth-fuzzing.md)** | Built-in `auth_fuzz` probes for two-identity bootstrap, GET-only BOLA differential oracle, mass assignment with read-back & restore, and checkout logic tampering. |
| **[Strix Sub-Harness Orchestration](docs/strix-orchestration.md)** | Detached `strixctl` control plane (`start` / `status` / `collect` / `stop`), wall-clock capping, local LLM routing, and Tier A `strix_poc_validated` ingestion. |
| **[Local Benchmark Lab](benchmarks/README.md)** | Loopback-only Docker benchmark suite (`crAPI`, `Juice Shop`, XBOW challenges), oracle catalog, and `harness bench` scoring. |
| **[Agent Strategy Rules (`program.md`)](program.md)** | Living Karpathy-style Markdown brain: financial bounty reward North Star, Dual-Proof standard, and bounded campaign discipline. |
| **[Dynamic Playbooks (`playbooks/`)](playbooks/)** | Human-editable, hot-reloaded Markdown playbooks dynamically loaded via `MarkdownBrain`. |
| **[Roadmap & Development Backlog](docs/plans/)** | Effectiveness roadmap and chronological engineering task backlog. |

## Security & License

- **Security Policy:** See [SECURITY.md](SECURITY.md) for authorized-use rules and private vulnerability reporting.
- **License (Source-Available + Commercial Dual License):**
  - **Personal / Hobbyist / Non-Commercial Use:** Free under the [PolyForm Noncommercial License 1.0.0](LICENSE).
  - **Commercial Use:** Requires a paid Commercial License. Please contact **Firehorse** at **[www.firehorse.it](https://www.firehorse.it)** (details in [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)).
