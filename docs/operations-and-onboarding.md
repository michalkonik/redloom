# Operations, First-Run Onboarding & Event Log Reference

## 1. Installing & Bootstrapping on a New Machine

1. **Clone & install Python environment:**
   ```bash
   git clone git@github.com:michalkonik/bounties-hunter.git
   cd bounties-hunter
   python3 -m venv .venv
   .venv/bin/pip install -e ".[dev]"
   ```
2. **Diagnose the host machine:**
   ```bash
   .venv/bin/harness doctor
   ```
   Reports OS/architecture, total/available host RAM, free disk space, GPUs, WiFi monitor-mode capability, Docker & `cybersec-kali` status, reachable local LLM endpoints, and installed vs. missing tools across all 39 Section 7 tools.
3. **Run the AI-orchestrated first-run setup wizard:**
   ```bash
   .venv/bin/harness setup
   ```
   - Prompts for your local AI endpoint URL (e.g. `http://127.0.0.1:8080/v1`) and primary/utility model IDs first.
   - Feeds the `HostDiagnosis` to your AI model to produce a tailored setup plan.
   - Calibrates `config.yaml` RAM watermarks and Docker cgroup limits for the host's actual RAM (backing up existing `config.yaml` first).
   - Walks step-by-step through installing Go tools, isolated Python venv tools, git/binary tools, building `cybersec-kali`, and running `scripts/solo_test_tools.py`.
   - If any installation step fails, your AI model automatically inspects `stderr` and suggests a targeted fix command.
   - You can also complete the exact same onboarding flow visually inside the **First-Run Setup Wizard** modal at `http://127.0.0.1:8787`.

---

## 2. Event Log & Startup Diagnostics Reference

All significant operational events are appended to `~/.tools/logs/events.jsonl` (or `.runtime/logs/events.jsonl` if `~/.tools` is unwritable). Each record contains `event_id`, `run_id`, `seq`, `timestamp`, `severity`, `category`, `event_code`, `mission_id`, `component`, `message`, `details`, and `remediation_hint`.

### Automatic Previous-Run Diagnostics (`StartupDiagnosticsAnalyzer`)

On every start (`harness serve` or `harness diagnostics`), the analyzer inspects the most recent previous `run_id` and proposes concrete `config.yaml` adjustments when critical or recurring errors are detected:

| Previous-Run Event Code(s) | Root Cause Detected | Automated `config.yaml` Proposal(s) |
|---|---|---|
| `RUN_STARTED` without `RUN_STOPPED` | Unclean shutdown (crash or host OOM kill) | Combined with RAM signals -> tighten RAM watermarks & concurrency |
| `RAM_RED_OOM_PAUSE`, `RAM_CHILD_TERMINATED`, `MISSION_PAUSED_LOW_RAM` | Severe host RAM pressure / OOM guard activation | Raise `resource_guard.green_min_available_gb`, set `resource_guard.green_max_concurrency: 1`, switch `llm.roles.utility_compactor` to primary model (single-model mode), lower `runner.docker_mem_limit` (`4g -> 2g`), lower `llm.max_context_ratio` (`0.60 -> 0.45`) |
| Repeated `RAM_ORANGE_PRESSURE` / `RAM_YELLOW_PRESSURE` | Frequent memory pressure during multi-hour runs | Lower `mission.compaction_interval_tries` (`8 -> 5`) |
| `LLM_TIMEOUT` | Local `llama-swap` model cold-load or long reasoning turn timeout | Double `llm.timeout_s` (up to `300.0s`) |
| `LLM_CONNECTION_ERROR`, `LLM_HTTP_ERROR` | `llama-swap` unreachable or swap/eviction error | Route `llm.roles.utility_compactor` to single primary model to avoid thrashing |
| `LLM_CONTEXT_OVERFLOW` | Prompt exceeded model `n_ctx` | Lower `llm.max_context_ratio` (`0.40`) and `mission.compaction_interval_tries` (`4`) |
| Repeated `LLM_REFUSAL_FALLBACK` (`>= 2`) | Censored model refusing authorized assessment role | Reassign `llm.roles.<role>` directly to `llm.fallback_uncensored_model` |
| Repeated `TOOL_TIMEOUT` (`>= 3`) | Quick tool scans consistently timing out | Increase `runner.quick_timeout_s` by `+60s` (up to `300s`) |
| Repeated `TOOL_RATE_LIMITED` (`>= 3`) | Targets frequently returning HTTP 429 / WAF blocks | Lower `runner.default_rate_limit_rps` to `1.0` |

Every applied proposal automatically saves a timestamped backup (`config.yaml.bak.<timestamp>`) and validates against `HarnessConfig` before writing.

---

## 3. Deterministic Dual-Proof Verifier Matrix

The LLM never self-grades findings. Every reported finding must satisfy one of the objective checks in `harness/core/verifiers.py`:

| Tier | `verifier_type` | Required Deterministic Evidence |
|---|---|---|
| **Tier A (PoC)** | `http_auth_bypass_diff` | Unauthenticated HTTP `200` with verified protected payload marker or confirmed privileged share access |
| **Tier A (PoC)** | `sqli_data_read` | Confirmed injectable parameter + DBMS banner or benign non-sensitive row marker |
| **Tier A (PoC)** | `db_direct_access` | Direct DB client response containing verified database version/banner (`PostgreSQL`, `MySQL`, `redis_version`, `PONG`, `SQLite`) |
| **Tier A (PoC)** | `file_read_sha256` | Valid 64-hex SHA256 digest of benign marker file read |
| **Tier A (PoC)** | `wifi_lease_connectivity` | NetworkManager IP lease and connectivity verification on allowlisted SSID |
| **Tier B (Exposure)** | `cve_kev_match` | Explicit `CVE-YYYY-NNNNN` or matched deterministic template ID |
| **Tier B (Exposure)** | `exposed_port_or_service` | Open high-risk port/service banner or SMB signing disabled (`signing:False`) |
| **Tier B (Exposure)** | `tls_crypto_weakness` | Explicit weak/deprecated TLS protocol (`TLS 1.0`/`1.1`/`SSLv3`) or expired certificate |
| **Tier B (Exposure)** | `secret_or_sast_match` | File path + line number + rule ID from `gitleaks` or `semgrep` (secret values redacted) |
| **Tier B (Exposure)** | `account_posture_exposure` | Verified missing SPF/DKIM/DMARC, suspicious local endpoint extension/persistence, or weak wireless config |

---

## 4. Running the Isolated Local Dress-Rehearsal Lab

```bash
# Start 127.0.0.1-only lab containers (DVWA, OWASP Juice Shop, Postgres, Redis)
docker compose -f docker/lab/docker-compose.yml up -d

# Solo-test installed tools and log versions
python3 scripts/solo_test_tools.py --out ~/.tools/versions.txt

# Run the automated unit + API + interactive/autonomous dress-rehearsal test suite
.venv/bin/python3 -m pytest -v

# Tear down lab containers when done
docker compose -f docker/lab/docker-compose.yml down -v
```
