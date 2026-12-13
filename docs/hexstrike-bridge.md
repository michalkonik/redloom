# HexStrike AI Managed Loopback Bridge (`hexstrikectl`)

`bounties-hunter` bridges [HexStrike AI](https://github.com/0x4m4/hexstrike-ai) (`~/.tools/src/hexstrike-ai`) as an **on-demand, loopback-only managed sub-harness** (`harness/tools/hexstrikectl.py` + `harness/adapters/hexstrike.py`).

## Why a Managed Loopback Bridge?

Upstream `hexstrike_server.py` is a Flask HTTP API server that exposes 150+ endpoints and binds `0.0.0.0` by default when started directly. Running it unmanaged would expose a local command-execution surface on the LAN, consume RAM continuously while idle, and bypass `bounties-hunter`'s `ScopeGuard`.

`hexstrikectl.py` solves all four problems without patching upstream code:

1. **Strict `127.0.0.1` Loopback Binding:** Imports `hexstrike_server.app` inside `~/.tools/src/hexstrike-ai/.venv/bin/python` and serves it via Werkzeug strictly on `127.0.0.1:<ephemeral-or-configured-port>` (never `0.0.0.0`).
2. **On-Demand Startup & Idle Auto-Shutdown:** Spawns the server only when an action is invoked and shuts it down automatically after `600 s` (10 minutes) of inactivity (configurable via `--idle-timeout` or `BH_HEXSTRIKE_IDLE_TIMEOUT_S`).
3. **`ResourceGuard` RAM Gate:** Samples host memory before spawning a new daemon and refuses startup in `ORANGE` or `RED` RAM states so local LLM workers are never destabilized.
4. **Hard `ScopeGuard` + Curated Tool Allowlist:**
   - Only 22 curated specialist web, API, recon, network, intelligence, and workflow endpoints are callable. Arbitrary-execution endpoints (`/api/command`, `/api/python/*`, `/api/files/*`, `metasploit`, `msfvenom`) are rejected before any HTTP call.
   - Every target-bearing parameter in `json_args` (`target`, `url`, `domain`, `endpoint`, `base_url`, `schema_url`, `target_url`, `host`, `ip`, `cidr`, embedded URLs, and auxiliary flags) is validated through `ScopeGuard.check()` **before** forwarding to `hexstrike_server.py`.

## Curated Specialist Tool Categories

| Category | Curated Tools | Purpose |
|---|---|---|
| **Intelligence** (`PASSIVE`) | `analyze_target`, `select_tools`, `detect_technologies`, `create_attack_chain` | Target profiling, tech-stack recommendations, and multi-stage attack-chain hypotheses. |
| **Workflows** (`PASSIVE`) | `recon_workflow`, `vuln_hunting_workflow`, `business_logic_workflow`, `osint_workflow` | Structured bug-bounty planning blueprints for orchestrator evaluation. |
| **API Security** (`LOW` / `INTRUSIVE`) | `graphql_scanner`, `jwt_analyzer`, `api_schema_analyzer`, `api_fuzzer` | GraphQL introspection/mutation audits, JWT posture checks, OpenAPI/Swagger audits, and method fuzzing. |
| **Web & Recon** (`PASSIVE` / `LOW` / `INTRUSIVE`) | `httpx`, `katana`, `subfinder`, `wafw00f`, `arjun`, `nuclei`, `ffuf`, `dalfox`, `nikto` | Scoped HTTP probing, crawling, parameter discovery, WAF detection, and template checks. |
| **Network** (`LOW`) | `nmap` | Scoped port and service enumeration. |

## CLI Usage

```bash
# List all curated tools (works offline; annotates host binary status if server is running)
python -m harness.tools.hexstrikectl list-tools
python -m harness.tools.hexstrikectl list-tools --category api

# Check loopback server health (pass --start to warm up on demand)
python -m harness.tools.hexstrikectl health --no-start
python -m harness.tools.hexstrikectl health --start

# Invoke a curated tool with explicit ScopeGuard enforcement
python -m harness.tools.hexstrikectl invoke analyze_target \
  '{"target": "http://127.0.0.1:18082"}' \
  --scope-target http://127.0.0.1:18082

# Or enforce a full mission Allowlist file
python -m harness.tools.hexstrikectl invoke graphql_scanner \
  '{"endpoint": "http://127.0.0.1:18082/graphql"}' \
  --scope-file /path/to/mission/allowlist.yaml

# Stop the managed loopback daemon cleanly
python -m harness.tools.hexstrikectl stop
```

## Orchestrator Output Contract

`hexstrikectl` emits normalized JSON compatible with `StructuredToolResult`:

- **`candidate_findings`**: Concrete vulnerabilities extracted from structured endpoints (`graphql_scanner`, `jwt_analyzer`, `api_schema_analyzer`, etc.), tagged `source: "hexstrike_ai"`.
- **`signals`**: Preserves rich interpretive context — `hexstrike_target_profile`, `hexstrike_selected_tools`, `hexstrike_recommendations`, `hexstrike_tech_recommendations`, `hexstrike_attack_vectors`, `hexstrike_workflow`, `hexstrike_stdout_excerpt`, and `scope_validated_targets` — so the orchestrator can reason over advisory leads and decide whether to verify them with native probes (`http_probe`, `auth_fuzz`), `strix`, or `shannon`.

## Installation & Health Verification

`scripts/provision_tools.sh` and `harness onboard` automatically build `~/.tools/src/hexstrike-ai/.venv` using Python 3.12 and install the core dependencies (`flask`, `requests`, `psutil`, `fastmcp`, `beautifulsoup4`, `selenium`, `webdriver-manager`, `aiohttp`, `mitmproxy`). Verify readiness anytime with:

```bash
harness doctor --refresh
```
