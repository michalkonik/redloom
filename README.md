# Bounties Hunter — Local Penetration Testing & Security Assessment Harness

A **localhost-served (`127.0.0.1` only), multi-hour, self-improving penetration test (pen-test) and security assessment harness** powered strictly by local LLMs (`llama-swap`, zero cloud APIs).

## Core Capabilities

1. **AI-Orchestrated First-Run Setup (`harness setup` / UI Setup Wizard):**
   - Diagnoses a new host machine (OS, CPU, RAM, disk, GPUs, Docker/Kali availability, local LLM servers, and installed vs. missing tools).
   - Uses the operator-provided AI model right at the start to build a host-calibrated setup plan, install missing tools, calibrate `config.yaml` RAM watermarks, and troubleshoot any install failure.
2. **Professional Event Log & Startup Config Diagnostics (`events.jsonl`):**
   - Records all significant lifecycle events, warnings, errors, and critical failures (local LLM timeouts, context overflows, refusal fallbacks, host RAM pressure/OOM pauses, tool crashes, scope blocks).
   - On every new start, automatically inspects the previous run for critical errors or unclean shutdowns and proposes concrete `config.yaml` changes (applied safely with automatic backups).
3. **Localhost Chat UI & 3-Mode Autonomy Slider (`harness serve`):**
   - Strictly bound to `127.0.0.1:8787` (non-loopback binds are refused in code).
   - Switch live between **`interactive`** (component-gated approval), **`semi-autonomous`** (risk-gated; parks intrusive actions while advancing safe hypotheses), and **`autonomous`** (unattended multi-hour loop bounded by `scope-guard`).
   - Live side panels for per-role `llama-swap` model assignment, Hypotheses queue, Try Ledger stream, Verified Findings, Event Log, and Host/Context RAM health.
4. **Hard Code-Enforced Security Boundary (`ScopeGuard` + `AuditLogger`):**
   - Blocks out-of-scope IPv4/IPv6/CIDRs, domains, URLs, SSIDs, local paths, destructive CLI flags, and active probing of third-party platforms before any binary runs.
   - Hash-chained append-only `audit.jsonl` per mission.
5. **Dual-Proof Standard & Keep/Discard Learning Ratchet:**
   - Deterministic Tier A (PoC) and Tier B (Verified Exposure) verifiers — zero LLM self-grading.
   - Every try logs `outcome_class`, `info_gain_score`, `ratchet_decision` (`KEEP`/`DISCARD`), and distilled `lesson_learned` to `mission.db` and `tries.jsonl`, promoting anonymized priors to `~/.tools/playbook_memory.db`.
6. **Host RAM Watchdog (`ResourceGuard`):**
   - Polls `/proc/meminfo` (`psutil`) enforcing `GREEN` / `YELLOW` / `ORANGE` / `RED` watermarks: proactive session compression, concurrency throttling, single-model mode fallback, and graceful child termination (`PAUSED_LOW_RAM`) so `llama-swap` and the host are never OOM-killed.

## Quick Start

```bash
# 1. Create virtual environment & install harness
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# 2. Diagnose host machine
.venv/bin/harness doctor

# 3. Run AI-orchestrated first-run setup wizard (dry-run or interactive)
.venv/bin/harness setup

# 4. Launch localhost Chat UI (127.0.0.1:8787)
.venv/bin/harness serve

# 5. Inspect previous-run startup diagnostics & proposed config fixes
.venv/bin/harness diagnostics
```

## Local Lab & Solo-Testing

```bash
# Provision Section 7 tools into ~/.tools/ and build cybersec-kali
bash scripts/provision_tools.sh

# Start isolated 127.0.0.1-only lab targets (DVWA, Juice Shop, Postgres, Redis)
docker compose -f docker/lab/docker-compose.yml up -d

# Solo-test every tool -> ~/.tools/versions.txt
python3 scripts/solo_test_tools.py

# Run full unit + API + lab dress-rehearsal test suite
.venv/bin/python3 -m pytest -v
```
