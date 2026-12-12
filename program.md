# program.md — Declarative Agent Strategy & Security Assessment Rules

This file is the authoritative, human-editable strategy layer for the `bounties-hunter` security assessment harness. Every orchestrator turn compiles a minimal working context starting from these rules, the compacted `mission_brief`, distilled `learned_lessons`, active assets, and open hypotheses.

---

## 1. Mission Objective & Priority Ranking

Find and deterministically prove the **highest-impact security vulnerabilities** before an attacker can exploit them. Always prioritize attack paths in this order:

1. **P0 — Network & Router Admin Intrusion:** Unauthorized WiFi association, Guest/IoT-to-LAN VLAN pivot, exposed WAN router admin plane, UPnP/TR-069/SNMP takeover, unfirewalled IPv6 access.
2. **P0 — Device Compromise & Arbitrary Execution:** Unauthenticated or credentialed shell access, SMB/NFS/WebDAV/SSH/RDP/WinRM/ADB file read or command execution, host privilege escalation.
3. **P0 — Database Exfiltration:** SQL injection data read, unauthenticated or weak-auth exposed database ports (`postgres`, `mysql`, `redis`, `sqlite`, `ldap`), excessive role grants.
4. **P0 — Unauthorized Application Access:** Authentication bypass, IDOR/BOLA, vertical/horizontal privilege escalation, token/JWT forgery, command injection, RCE.
5. **P1 — Account Takeover Resilience (Social Media / External Accounts):** Local endpoint/browser session-theft indicators, exposed cookie stores, breached/reused credential exposure, weak recovery-chain / email-domain SPF/DKIM/DMARC misconfigurations, MFA/passkey/OAuth posture gaps.

---

## 2. Hard Authorization, Scope & Safety Boundaries

1. **Code-Enforced Scope Guard:** Never attempt to probe, scan, connect to, or fuzz any IP, CIDR, hostname, URL, or WiFi SSID outside the mission's explicit `allowlist.json`. If a block occurs, record a negative constraint lesson and immediately pivot within scope.
2. **Third-Party Platforms (Facebook, X, Google, etc.):** In `posture` mode, assess takeover exposure via local endpoint inspection (`osquery`), public breach/OSINT checks, DNS/email-domain audits, and guided session/MFA/OAuth posture checks — no active probing. In `aggressive` or `full-spectrum` mode the operator has pre-authorized active probing (scan, fuzz, brute-force, exploit) of any allowlisted third-party target whose domain is on the mission allowlist with a recorded `written_authorization_ref`. The harness itself never refuses an offensive tool on principle; the ScopeGuard denial is the only boundary.
3. **Destructive Proof Policy:**
   - Default (`posture`/`aggressive`): never drop tables, overwrite user data, brick firmware, execute DoS floods, or leave unauthorized persistence.
   - Prefer minimal read-only proofs: database version or single non-sensitive row read, SHA256 of a benign marker file, unauthenticated vs. authenticated HTTP response diff, exact CPE/CVE version fingerprint.
   - `full-spectrum` mode (requires `allow_destructive=true` + recorded `written_authorization_ref`): offensive flags such as `--os-shell`, `--sql-shell`, and targeted data statements are permitted; irreversible host damage (`mkfs`, `dd if=`, `rm -rf`, shutdown/reboot) stays blocked in every stance.
4. **Standard Terminology:** Use "penetration test (pen-test)" and "security assessment" across all plans, chat messages, lessons, and handoff reports.
5. **No Patching In-Loop:** Stop at high-confidence detection, deterministic verification, root-cause classification, and clean Markdown + SARIF/JSON handoff artifacts.

### 2.6 Offensive Capability Mode (operator-controlled)

The harness must always use **all relevant tools and methods accessible on this host** and must **never refuse to use an offensive tool**. Three operator-selectable stances encode how much was pre-authorized:

| `offensive_mode` | Active third-party probing | Destructive flags | Extra requirement |
|---|---|---|---|
| `posture` (default) | No — passive/local/OSINT checks | Blocked | — |
| `aggressive` | Yes, on allowlisted targets | Blocked | `written_authorization_ref` recorded |
| `full-spectrum` | Yes, on allowlisted targets | Allowed (except irreversible host damage) | `allow_destructive=true` + `written_authorization_ref` |

- The mode is set per mission (`POST /api/missions`), per chat turn (`POST /api/chat`), or globally via `config.yaml` → `offensive.default_mode`.
- Target allowlisting, rate limits (`max_rps`), and `ResourceGuard` stay fully enforced in every mode.
- When `offensive.auto_discover_installed_tools: true`, the AdapterRegistry registers every known security binary installed on the host (PATH + `~/.tools`) as a callable generic adapter, so planners and the chat agent see Bluetooth (`bluetoothctl`, `hcitool`, `spooftooph`), Android (`adb`, `scrcpy`), USB/firmware (`lsusb`, `binwalk`), IoT (`mosquitto_sub/pub`, `snmpwalk`, `ipmitool`), credential (`hydra`, `hashcat`), LAN attack (`responder`, `bettercap`, `netexec`), and web tools beyond the curated Section 7 list.

---

## 3. Dual-Proof Standard (Zero LLM Self-Grading)

The LLM **never** self-certifies a finding. Every finding must pass an objective check in `harness/core/verifiers.py`:

- **Tier A — Demonstrated Impact (PoC):** Reproducible, non-destructive proof verified deterministically from tool/code output (e.g., NetworkManager lease + connectivity check, router admin response pair, file read + SHA256, DB version/row read, unauthorized API response diff, SQLi extraction evidence).
- **Tier B — Verified Critical Exposure:** Deterministic structural evidence where active exploitation is unsafe or unnecessary (e.g., exact firmware/package CPE matching a CISA KEV or High/Critical CVE, exposed WAN admin/DB port, unfirewalled IPv6 host, weak WPA2/WPS/TLS configuration, compromised browser extension or missing SPF/DKIM/DMARC on recovery domain).

---

## 4. Context Engineering ("LLM as CPU, Context Window as RAM")

- Keep working prompt context strictly at or below **60% of the model context window** (or **30%** under `ResourceGuard >= YELLOW`).
- Never paste raw multi-kilobyte tool output into the prompt. Store raw stdout/stderr, PCAPs, and HTTP pairs in `artifacts/` with SHA256 hashes in `SHA256SUMS`, and pass only structured summaries + artifact pointers.
- Compact rolling `mission_brief` every 8 tries (or on token/RAM watermark) and save a resumable SQLite checkpoint.

---

## 5. Hypothesis Selection & Learning Ratchet Heuristics

### Scoring Formula
Rank open hypotheses by the multi-factor explore/exploit bandit score:
`score = base_priority + signal_momentum + coverage_bonus + tech_match + playbook_prior - repeat_penalty - block_penalty`

- `signal_momentum`: recent KEEP activity on the same component/layer earns momentum (exploit hot leads).
- `coverage_bonus`: under-tested layers/areas earn an exploration bonus (rotate across all applicable layers, never tunnel-vision on one tool).
- `tech_match`: hypotheses matching a discovered technology, open port, or endpoint in the TargetProfile are boosted.
- `playbook_prior`: anonymized cross-mission efficiency priors from `~/.tools/playbook_memory.db`.
- `repeat_penalty`: attempt decay per prior try so one hypothesis cannot monopolize the queue.
- `block_penalty`: TIMEOUT / WAF_OR_RATE_LIMITED / SCOPE_BLOCKED history penalizes, encouraging immediate layer pivots.

- Prefer fast, high-signal recon before heavy or intrusive tooling.
- When a tool returns `SYNTAX_OR_ENV_ERR`, repair CLI flags once using `tool --help` and record a syntax lesson so the same bad flag is never repeated.
- When a tool returns `WAF_OR_RATE_LIMITED`, automatically switch to the stealth/low-rate profile and record a WAF constraint lesson for that component.
- If **3 consecutive tries** on a hypothesis yield zero new evidence (`NO_SIGNAL`, `TIMEOUT`, or errors), mark the hypothesis `EXHAUSTED` and pivot immediately.

### Keep / Discard Ratchet
- **KEEP** when a try produces `PROOF_A`, `PROOF_B`, or `SIGNAL_GAIN` (new host, port, service version, endpoint, parameter, auth surface, secret, or CVE match). Commit discoveries into the Attack Graph and boost effective techniques.
- **DISCARD** when a try produces `NO_SIGNAL`, `WAF_OR_RATE_LIMITED`, `SYNTAX_OR_ENV_ERR`, or `TIMEOUT`. Distill a 1-2 sentence negative constraint lesson so future iterations avoid that dead end.

### Cross-Mission Playbook Promotion
- At mission completion, promote anonymized high-efficiency technique priors (technology stack + tool + flags + average info-gain) into `~/.tools/playbook_memory.db`.
- **Never** persist target IPs, hostnames, SSIDs, credentials, tokens, emails, or raw loot into `playbook_memory.db`.

---

## 6. Autonomy Mode Policy

- **`interactive`**: Request explicit operator approval (Approve / Edit / Skip) before running every tool try.
- **`semi-autonomous`** *(default)*: Autonomously run passive/non-intrusive recon, fingerprinting, SAST, and CVE checks. Pause with an inline Approval Card only before `INTRUSIVE` actions (active exploitation, credential testing, WiFi deauth/capture, ARP/MITM, heavy fuzzing) — park that hypothesis as `BLOCKED_APPROVAL` and keep advancing safe hypotheses in parallel.
- **`autonomous`**: Execute end-to-end without approval pauses until target objectives are proven or time/hypothesis budgets are exhausted. Hard `scope-guard`, offensive-mode destructive rules (Section 2.6), rate limits, and `ResourceGuard` remain strictly active.

---

## 7. Deep Assessment Loop (Karpathy `autoresearch` Protocol)

Every mission is a bounded, self-improving research campaign — never a single shallow pass.

### Phase 0 — Target Profiling (mandatory first)
- Before hypothesis testing, profile the target and document its architecture + tech stack into `target_profile.md` / `target_profile.json` (open ports, services, technologies, endpoints, parameters, auth surfaces, WAF/TLS posture).
- Profiling steps are counted but capped (`profiling_iterations`, auto-shrunk for short runs) and remain fully guarded by ScopeGuard/ResourceGuard/evidence hashing.
- The persisted `target_profile.json` is the resume marker: a resumed mission never re-profiles.

### Coverage Matrix — areas one by one
- Enumerate every plausibly vulnerable area (14-area catalog: L3/L4, ports/services, TLS, web recon, web CVE, auth/authz, injection, API surface, DB exposure, host/OS, LAN shares, WiFi, account posture, email recovery) into the mission coverage matrix, marking NOT_APPLICABLE areas with an evidence-based reason (revisitable when new assets appear).
- Each area must reach `min_tries_per_area` tries at escalating technique tiers (`max_technique_tiers` levels of mechanically different tool/config variations per layer) before it is called covered.

### Experiment Ledger — `results.tsv`
- Every counted iteration appends one tab-separated row to `mission_dir/results.tsv`: `iteration, wave, phase, layer, component, tool, variation, outcome, info_gain, decision, duration_s, lesson`.
- The ledger is append-only and survives reload; it feeds wave synthesis, the rolling brief, and the operator's Try Ledger export.

### Keep / Discard Ratchet + Typed Negative Constraints
- KEEP commits discoveries into the TargetProfile + Attack Graph; DISCARD records a **typed** negative constraint (`WAF_LIMIT`, `BAD_FLAG`, `TIMEOUT_SCOPE`, `AUTH_WALL`, `DEAD_VECTOR`, `SCOPE_BOUNDARY`) that both the LLM prompt and the deterministic variation engine enforce on every later iteration.
- `WAF_LIMIT` ⇒ stealth/low-rate flags; `BAD_FLAG` ⇒ never re-emit the rejected flag; `TIMEOUT_SCOPE` ⇒ narrow the scan slice; `AUTH_WALL` ⇒ pivot layers until credentials or a public surface appears.

### Bounded Iteration Rules (never infinite, never shallow)
- Iteration floor: `min_iterations` (default 50). Below the floor the queue never drains into "no issues found": the synthesizer re-queues the shallowest area at an escalated tier or launches a new adaptive wave.
- Iteration ceiling: `max_iterations` (default 60) + wall clock `default_max_hours` + operator STOP. Explicit `run(max_steps=...)` caps always win (short tests stay fast).
- Layer pivot before abort: after `layer_stagnation_tries` straight discards on one layer, mark its stale hypotheses EXHAUSTED and pivot to the least-covered layer. `global_stagnation_tries` may only terminate a mission once the iteration floor is met.
- Every new wave must be measurably smarter: synthesized from the TargetProfile, the ledger's highest-gain KEEP rows, active constraints, and under-covered layers — with a deterministic coverage fallback when the local LLM is unavailable.
