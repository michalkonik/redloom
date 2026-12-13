# Tools & Secondary Harnesses Reference — Bounties Hunter

Bounties Hunter orchestrates four tiers of assessment capabilities through a single normalized `AdapterRegistry` (`harness/adapters/registry.py`):

1. **Built-in Zero-Dependency Python Probes** — shipped inside `harness/tools/` and always available regardless of host tooling.
2. **First-Class Curated Tool Adapters** — structured CLI wrappers and deterministic output parsers in `harness/adapters/`.
3. **Orchestrated Secondary Harnesses & Autonomous Sub-Agents** — multi-agent pentesting and threat-modeling harnesses (`strix` via `strixctl`, `shannon`, `stride_gpt`, `vulnhuntr`, `hexstrike_mcp`, `promptfoo`, `garak`, `routersploit`, `emba`).
4. **Host-Wide Auto-Discovered Security Binaries** — automatic scanning of `~/.tools/bin`, `~/.tools/venvs/*/bin`, `~/.local/bin`, `~/.local/go/bin`, and `PATH` (`harness/core/tool_discovery.py`) when `offensive.auto_discover_installed_tools: true`.

Every tool invocation passes through `ScopeGuard.authorize()`, `TokenBucketRateLimiter`, `ResourceGuard.can_launch_tool()`, and `ToolAdapter.binary_available()` before execution.

---

## 1. Built-in Zero-Dependency Python Probes (`harness/tools/`)

These probes run on the harness's own Python interpreter (`binary_available()` is always `True` except `strixctl`, which checks for the Strix binary) and emit the shared structured JSON contract (`endpoints`, `params`, `assets`, `candidate_findings`, `signals`).

| Adapter Name | Aliases | Module | Planner Layer | Default Risk | Capabilities |
|---|---|---|---|---|---|
| `http_probe` | — | `harness.tools.http_probe` | `web_probe` | `LOW` | Built-in HTTP/HTTPS recon, header/security-posture inspection, unauthenticated diffing, IDOR probing, and safe read-only SQLi checks. |
| `surface_intel` | `ct_logs`, `origin_exposure`, `baas_mining` | `harness.tools.tier1_surface` | `surface_exposure` | `LOW` | Tier-1 Angle 1.1: `crt.sh` Certificate Transparency shadow-subdomain mining, CDN-aware origin-IP bypass detection, and JS bundle BaaS key (Supabase/Firebase) + GraphQL introspection probing. |
| `side_door_probe` | `side_door`, `subdomain_sweep` | `harness.tools.tier1_surface` | `side_door` | `LOW` | Tier-1 Angle 1.2: Auxiliary subdomain sweep (~80 labels) and side-door panel discovery (Grafana, Kibana, phpMyAdmin, GitLab, Spring Actuator, `.env`, open self-registration). |
| `api_exhaustion` | `exhaustion` | `harness.tools.tier1_surface` | `api_exhaustion` | `LOW` | Tier-1 Angle 1.3: Auto-discovers expensive API/LLM endpoints from JS bundles and runs bounded burst probes to verify HTTP 429 / `Retry-After` / `X-RateLimit-*` metering. |
| `auth_fuzz` | `auth_bootstrap`, `bola`, `mass_assign`, `logic_abuse`, `tier2_auth` | `harness.tools.tier2_auth` | `auth_fuzz` | `LOW` (write modes `INTRUSIVE`) | Tier-2 Angle 2.1: Two-identity registration/login bootstrap (0600 per-origin state file), GET-only BOLA differential oracle, mass assignment with read-back & restore, and coupon/checkout tampering. |
| `strixctl` | `strix`, `deep_exploit`, `strix_orchestration` | `harness.tools.strixctl` | `deep_exploit` | `INTRUSIVE` (`status`/`collect`/`stop` are `LOW`) | Detached sub-harness controller for multi-agent Strix Docker scans (`start`, `status`, `collect`, `stop`) with wall-clock enforcement and Tier A `strix_poc_validated` ingestion. |

---

## 2. First-Class Curated Tool Adapters (`harness/adapters/`)

| Adapter | Aliases | Layer | Default Risk | Execution | Deterministic Parsing & Verifier Mapping |
|---|---|---|---|---|---|
| `nmap` | — | `network` | `LOW` | Native or `cybersec-kali` | Sanitizes hang-prone flags (`--host-timeout 65s`, safe UDP defaults); parses open ports, service versions, high-risk exposed ports (`23, 445, 3306, 3389, 5432, 5555, 6379, 27017` → `exposed_port_or_service`), and NSE CVEs (`cve_kev_match`). |
| `testssl` | `testssl.sh` | `tls` | `PASSIVE` | Native or `cybersec-kali` | Detects deprecated TLS 1.0/1.1, SSLv3/POODLE, Heartbleed, and expired certificates (`tls_crypto_weakness`). |
| `netexec` | `nxc`, `smbmap`, `impacket`, `bettercap` | `lan_shares` | `INTRUSIVE` | Native (`~/.tools/venvs`) | Normalizes `nxc <proto> <target>` syntax across SMB/SSH/RDP/WinRM/LDAP/FTP/VNC/NFS/MSSQL/PSQL/WMI; detects `(Pwn3d!)/ADMIN` access (`http_auth_bypass_diff` Tier A) and `signing:False` (`exposed_port_or_service`). |
| `nuclei` | — | `web_cve` | `LOW` | Native (`~/.tools/bin`) | Parses JSONL (`-jsonl`) and text template matches into `cve_kev_match` findings with severity and matched URLs; stealth mode adds `-rl 5 -c 2`. |
| `httpx` | `subfinder`, `katana`, `whatweb`, `wafw00f`, `ffuf`, `arjun` | `web_recon` | `LOW` | Native (`~/.tools/bin` / venvs) | Extracts discovered URLs, web assets, and query parameters; stealth mode adds `-rl 3`. |
| `sqlmap` | — | `web_sqli` | `INTRUSIVE` | Native (`~/.tools/venvs`) | Always enforces `--batch`; extracts injectable parameter and DBMS banner (`sqli_data_read` Tier A); stealth mode adds `--delay=2 --threads=1`. |
| `jwt_tool` | `jwt`, `jwt_audit`, `jwt-tool` | `auth_jwt` | `LOW` | Native (`~/.tools/src/jwt_tool/.venv`) | Decodes JWTs (raw or from `--session-file`), audits `alg:none`, asymmetric/symmetric confusion, `kid`/`jku`/`x5u`/`jwk` headers, and weak HMAC secrets; emits structured findings + `signals.modified_tokens`. |
| `schemathesis` | `openapi_fuzz`, `graphql_fuzz`, `schema_fuzz`, `st` | `web_api` | `INTRUSIVE` | Native (`~/.tools/venvs`) | Property-based OpenAPI/Swagger/GraphQL testing over URLs or local files with live Session Vault auth header/cookie injection (`--session-file`) and strict `--rate-limit` RPS caps; maps `object_level_authorization`/`ignored_auth` (`api_auth_bypass`) and 5xx errors (`api_schema_error`). |
| `semgrep` | — | `sast` | `PASSIVE` | Native (`~/.tools/venvs`) | Parses JSON SAST findings (`path:line`, `rule_id`, CWE → `secret_or_sast_match`). |
| `whitebox_audit` | `vulnhuntr`, `whitebox`, `sast_callgraph`, `semgrep_vulnhuntr` | `sast` | `PASSIVE` | Native (`~/.tools/venvs`) | Unified `Vulnhuntr` (routed to local `llama-swap`) + `Semgrep` source analyzer over `<mission_dir>/src/`; deduplicates and corroborates `file:line` call-graph candidates (`whitebox_callgraph_sink`) and `shannon_handoff_targets` while preserving low-confidence `advisory_leads`. |
| `gitleaks` | — | `secrets` | `PASSIVE` | Native (`~/.tools/bin`) | Treats exit code `1` as leaks found; emits `secret_or_sast_match` with raw secret values redacted. |
| `trivy` | `lynis`, `osquery` | `host_cve` | `PASSIVE` | Native or `cybersec-kali` | Parses High/Critical OS, filesystem, and container CVEs (`cve_kev_match`). |
| `db_client` | `psql`, `mysql`, `redis-cli`, `sqlite3`, `ldapsearch` | `database` | `INTRUSIVE` | Native or `cybersec-kali` | Verifies direct database banner/version reads (`PostgreSQL`, `MySQL`, `MariaDB`, `redis_version`, `PONG`, `SQLite` → `db_direct_access` Tier A). |
| `wifite2` | `hcxdumptool`, `hcxtools`, `aircrack-ng`, `reaver`, `bully`, `pskracker`, `hashcat`, `nmcli` | `wifi` | `INTRUSIVE` | `cybersec-kali` / Host | Verifies IP lease connectivity (`wifi_lease_connectivity` Tier A) and weak wireless configurations (`WPS`, `WEP`, `TKIP`, `PMF: Disabled` → `account_posture_exposure`). |
| `dns_email_audit` | `local_browser_audit`, `theharvester`, `sherlock`, `breach_check` | `account_takeover` | `PASSIVE` | Python / Native | Audits SPF/DKIM/DMARC, local browser/endpoint posture, and OSINT exposure (`account_posture_exposure`). |

---

## 3. Orchestrated Secondary Harnesses & Autonomous Sub-Agents

Bounties Hunter routes local `llama-swap` roles (`config.yaml` → `llm.roles`) to autonomous security sub-harnesses and heavy external frameworks:

| Sub-Harness | Adapter / Control Plane | `llm.roles` Key | Layer | Execution Model & Purpose |
|---|---|---|---|---|
| **Strix** (`usestrix/strix`) | `StrixCtlAdapter` → `harness/tools/strixctl.py` | `strix` | `deep_exploit` | **Detached Docker multi-agent pentester.** Launched via fast one-shot `strixctl start`, polled with `status`, capped by `--wall-clock` (default 1500 s), and ingested via `collect` into Tier A `strix_poc_validated` findings. Points at local `llama-swap` (`127.0.0.1:8080/v1`) by default. See [Strix Orchestration](strix-orchestration.md). |
| **Shannon** (`KeygraphHQ/shannon`) | `ShannonAdapter` → `harness/tools/shannonctl.py` | `shannon` | `deep_exploit` | **Detached white-box source-to-live-exploit pentester (Docker + Temporal).** Launched via `shannonctl start <url> --repo-path <dir>`, polled via `status` (with live Temporal JSON progress), and ingested via `collect` (`report.json` / `report.sarif` / Markdown) into Tier A `shannon_exploit_verified` findings plus `signals.shannon_analysis_leads` for orchestrator interpretation. Routed locally via generated `models.json` to `llama-swap` (`host.docker.internal:8080/v1`). See [Shannon Orchestration](shannon-orchestration.md). |
| **STRIDE GPT** (`mrwadams/stride-gpt`) | `SubHarnessAdapter("stride_gpt")` | `stride_gpt` | `sub_harness` | `PASSIVE` local STRIDE threat-modeling sub-harness for architecture and attack-surface analysis. |
| **Vulnhuntr + Semgrep** (`protectai/vulnhuntr`) | `WhiteboxAuditAdapter` → `harness/adapters/whitebox_audit.py` | `vulnhuntr` | `sast` | `PASSIVE` unified white-box analyzer combining `Semgrep` SAST and `Vulnhuntr` LLM call-graph tracing (routed to local `llama-swap` via `OPENAI_BASE_URL`/`OPENAI_MODEL`) into deduplicated, corroborated `file:line` candidates ready for `Shannon` or `http_repeater`. |
| **HexStrike AI** (`0x4m4/hexstrike-ai`) | `HexStrikeAdapter` → `harness/tools/hexstrikectl.py` | — | `mcp` | **On-demand loopback-only (`127.0.0.1`) specialist bridge.** Enforces `ScopeGuard` before forwarding, gates startup with `ResourceGuard`, auto-shuts down after 10 min idle, and exposes 22 curated intelligence, workflow, API (`graphql_scanner`, `jwt_analyzer`, `api_schema_analyzer`), web, and network tools. See [HexStrike Bridge](hexstrike-bridge.md). |
| **Promptfoo** | `GenericCliAdapter("promptfoo")` | — | `llm_target` | Automated red-teaming and prompt-injection evaluation against target LLM endpoints (`LOW` risk). |
| **Garak** | `GenericCliAdapter("garak")` | — | `llm_target` | Active LLM vulnerability scanner for target AI applications (`INTRUSIVE` risk). |
| **RouterSploit** (`threat9/routersploit`) | `GenericCliAdapter("routersploit")` | — | `router` | Embedded router/IoT exploitation framework (`INTRUSIVE`, `cybersec-kali`). |
| **EMBA** | `GenericCliAdapter("emba")` | — | `firmware` | Heavy (`is_heavy=True`, `PASSIVE`) automated embedded Linux/IoT firmware analyzer. |

---

## 4. Host-Wide Auto-Discovered Security Tools & Active Health Verification (`harness/core/tool_discovery.py`)

When `offensive.auto_discover_installed_tools: true` (default), `AdapterRegistry` scans `~/.tools/bin`, `~/.tools/venvs/*/bin`, `~/.local/bin`, `~/.local/go/bin`, and `PATH` and runs cached active executable health probes (`discover_security_tools_health()` / `probe_executable()`). Only binaries that verify as **`READY`** are registered as `GenericCliAdapter`s; broken binaries, non-executable files, broken symlinks, and empty virtualenvs are classified as **`BROKEN`** and excluded from planner selection until repaired:

| Category | Auto-Discovered Binaries |
|---|---|
| **Web Recon & Fuzzing** | `subfinder`, `httpx`, `katana`, `amass`, `assetfinder`, `waybackurls`, `gau`, `whatweb`, `wafw00f`, `ffuf`, `gobuster`, `wfuzz`, `dirb`, `dirsearch`, `nikto`, `arjun`, `paramspider`, `curl` |
| **Web Exploitation & Proxy** | `nuclei`, `sqlmap`, `commix`, `dalfox`, `schemathesis`, `jwt_tool.py` / `jwt`, `mitmdump` / `mitmproxy` |
| **Network & LAN Discovery/Attack** | `nmap`, `masscan`, `rustscan`, `arp-scan`, `nbtscan`, `avahi-browse`, `netdiscover`, `responder`, `bettercap`, `netexec` / `nxc` / `crackmapexec`, `smbmap`, `enum4linux-ng`, `rpcclient`, `smbclient`, `getsecrets`, `secretsdump`, `psexec` |
| **Credentials & Passwords** | `hydra`, `medusa`, `hashcat`, `john` |
| **IoT, Hardware, Mobile & Device Mgmt** | `ipmitool`, `onesixtyone`, `snmpwalk`, `snmpcheck`, `adb`, `scrcpy`, `bluetoothctl`, `hcitool`, `spooftooph`, `rfcomm`, `lsusb`, `udevadm`, `socat`, `mosquitto_sub`, `mosquitto_pub` |
| **Wireless** | `wifite`, `aircrack-ng`, `hcxdumptool`, `reaver`, `bully`, `pskracker` |
| **Host, Code, Secrets & Firmware** | `semgrep`, `gitleaks`, `trivy`, `lynis`, `binwalk`, `emba`, `cve-bin-tool`, `yara` |
| **OSINT & Account Posture** | `sherlock`, `theHarvester` |

---

## 5. Containerization (`cybersec-kali`) & Binary-Availability Gate

- **Cgroup-Capped Container Execution (`docker/cybersec-kali/`):** Tools marked `requires_kali=True` (`nmap`, `testssl`, `db_client`, `wifite2`, `routersploit`, `binwalk`, `arp-scan`, `avahi-browse`, `responder`, `bettercap`, `spooftooph`) can run either natively on the host or inside the `cybersec-kali` container via `kali-run` with `--memory 4g --pids-limit 256` (`--memory 6g` for heavy tools).
- **Active 3-State Health Verification & Binary-Availability Gate (`HostDoctor` + `ToolAdapter.binary_available()`):** `HostDoctor` actively verifies every curated tool and sub-harness (`--version` / `--help`, 5 s timeout, cached per process with `POST /api/doctor/refresh` and `harness doctor --refresh`) into `READY`, `BROKEN`, or `MISSING` (and performs a single batched `command -v` check inside `cybersec-kali` for containerized tools). Broken virtualenvs (such as an empty `~/.tools/venvs/strix`) or unbuilt source checkouts are never reported as `READY` in the planner or Live Architecture UI. Before executing any action, `HypothesisPlanner` also enforces `ToolAdapter.binary_available()` so campaigns never waste iterations on exit-127 failures and pivot immediately to verified tools or built-in Python probes.

---

## 6. 19-Area Coverage Matrix → Layer → Tool Mapping

`CoverageMatrix` (`harness/core/coverage.py`) maps every target kind (`url`, `host`, `subnet`, `wifi`, `account`, `local_path`) across 19 assessment areas spanning 17 layers:

| Area Key | Layer | Priority | Applies To | Primary Tools / Probes |
|---|---|---|---|---|
| `ports-services` | `network` | 95 | `host`, `subnet`, `url` | `nmap`, `rustscan`, `masscan` |
| `wireless` | `wifi` | 95 | `wifi` | `wifite2`, `hcxdumptool`, `aircrack-ng`, `nmcli` |
| `web-recon` | `web_recon` | 94 | `url`, `host` | `httpx`, `katana`, `ffuf`, `arjun`, `wafw00f`, `http_probe` |
| `web-cve` | `web_cve` | 93 | `url`, `host` | `nuclei` |
| `auth-logic-abuse` | `auth_fuzz` | 93 | `url` | `auth_fuzz` (`bootstrap`, `bola`, `mass_assign`, `logic_abuse`) |
| `web-auth` | `web_probe` | 92 | `url` | `http_probe`, `jwt_tool`, `dalfox` |
| `db-exposure` | `database` | 91 | `host`, `subnet` | `db_client` (`psql`, `mysql`, `redis-cli`, `sqlite3`) |
| `subdomain-exposure` | `surface_exposure` | 90 | `url`, `host` | `surface_intel` (`ct_logs`, `origin_exposure`, `baas_mining`), `subfinder` |
| `network-l3` | `network` | 88 | `host`, `subnet`, `url` | `nmap`, `arp-scan`, `avahi-browse` |
| `side-door-portals` | `side_door` | 87 | `url`, `host` | `side_door_probe` (`subdomain_sweep`, `side_door`) |
| `web-injection` | `web_sqli` | 86 | `url` | `sqlmap`, `http_probe`, `commix` |
| `lan-shares` | `lan_shares` | 85 | `host`, `subnet` | `netexec`, `smbmap`, `enum4linux-ng` |
| `api-surface` | `api_surface` | 84 | `url` | `http_probe`, `schemathesis`, `arjun` |
| `account-posture` | `account_takeover` | 82 | `account`, `host` | `local_browser_audit`, `sherlock`, `theharvester` |
| `host-os` | `host_cve` | 80 | `host` | `trivy`, `lynis`, `osquery` |
| `email-recovery` | `account_takeover` | 78 | `account` | `dns_email_audit` |
| `deep-exploitation` | `deep_exploit` | 76 | `url` | `strixctl` (`start`, `status`, `collect`, `stop`) |
| `tls-posture` | `tls` | 75 | `host`, `url` | `testssl` |
| `api-exhaustion` | `api_exhaustion` | 74 | `url` | `api_exhaustion` (`exhaustion`) |

---

## 7. Verified Phase 1 Control Planes & Integration Gate (`TASK-08`)

Every Phase 1 secondary harness and first-class tool adapter has been verified end-to-end via `harness doctor --refresh` (0 `BROKEN` states) and live benchmark execution (`harness bench --suite quick` against local `juice-shop` and `crapi` fixtures):

| Tool / Sub-Harness | Verified Control Plane | Local LLM / Runtime Wiring | Safety & Lifecycle Guarantees |
|---|---|---|---|
| **Strix** (`strix` / `strixctl`) | `harness/tools/strixctl.py` + `StrixCtlAdapter` | Local `llama-swap` (`127.0.0.1:8080/v1`, `STRIX_LLM=openai/qwen3.8-flash-next-uncensored-2`, `LLM_PREFLIGHT_TIMEOUT=120` for cold starts) | `ResourceGuard` RAM gate, `0600` instruction file, wall-clock cap, bounded pre-report `_drain_detached_strix()` poll/collect/stop, labeled Docker container cleanup (`strix-run-id`). |
| **Shannon** (`shannon` / `shannonctl`) | `harness/tools/shannonctl.py` + `ShannonAdapter` | Generated `models.json` → `host.docker.internal:8080/v1` (Docker + Temporal on `127.0.0.1:7233`) | `ResourceGuard` RAM gate, `ScopeGuard` validation, `0600` config/auth secrets, Tier A `shannon_exploit_verified` + advisory `signals.shannon_analysis_leads`. |
| **HexStrike AI** (`hexstrike_ai` / `hexstrikectl`) | `harness/tools/hexstrikectl.py` + `HexStrikeAdapter` | On-demand loopback-only (`127.0.0.1`) HTTP bridge to `~/.tools/src/hexstrike-ai/.venv` | `ScopeGuard` pre-forward validation, `ResourceGuard` RAM gate, 10-minute idle auto-shutdown, 22 curated tool mappings. |
| **Vulnhuntr + Semgrep** (`whitebox_audit` / `vulnhuntr`) | `harness/adapters/whitebox_audit.py` + `WhiteboxAuditAdapter` | Local `llama-swap` (`OPENAI_BASE_URL` / `OPENAI_MODEL` bridged from `llm.roles.vulnhuntr`) + `semgrep scan --json` | `LOCAL_ONLY_TOOLS` scope enforcement, cross-engine `(file, line_bucket, vuln_class)` deduplication, graceful non-Python skip, `shannon_handoff_targets`. |
| **jwt_tool** (`jwt_tool`) | `harness/adapters/jwt_adapter.py` + `JwtToolAdapter` | Isolated Python 3.12 venv at `~/.tools/src/jwt_tool/.venv` | Session Vault token extraction, `-np` default, rate caps (`-rt 5` / stealth `-rt 1`), cracked-secret redaction, `signals.modified_tokens`. |
| **Schemathesis** (`schemathesis`) | `harness/adapters/schemathesis_adapter.py` + `SchemathesisAdapter` | `~/.tools/venvs/schemathesis/bin/schemathesis` (v4.x) | Session Vault auth header/cookie injection, strict RPS caps (`--rate-limit 5/s` / stealth `1/s`), `--max-time 90`, security checks (`ignored_auth`, `object_level_authorization`). |
| **mitmproxy Capture** (`proxy_capture`) | `harness/tools/proxy_capture.py` + `mitm_capture_addon.py` | Ephemeral loopback (`127.0.0.1:<port>`) `~/.tools/venvs/mitmproxy/bin/mitmdump` | ScopeGuard traffic filtering, SQLite `captured_traffic` + `session_vault_refs`, secret redaction, atomic `0600` Session Vault (`sessions.json`), guaranteed teardown. See [Traffic Capture](traffic-capture.md). |

### Re-running the Phase 1 Verification Gate

```bash
# 1. Verify zero BROKEN states across all Phase 1 tools
harness doctor --refresh

# 2. Run the quick benchmark suite against local crAPI & Juice Shop fixtures
scripts/bench_up.sh --suite quick
harness bench --suite quick
```

Scoreboard history is appended to [`benchmarks/scoreboard.tsv`](../benchmarks/scoreboard.tsv) (schema v1, 12-column TSV).
