# Deep Iterative Campaign Loop — Architecture & Mechanics

RedLoom executes multi-hour assessments through a **Karpathy-style bounded iterative loop** (`program.md` + `results.tsv` + Keep/Discard ratchet) designed to profile a target thoroughly, systematically cover every applicable attack surface, escalate test variations across tiers, and learn from every iteration without running infinitely.

---

## 1. Phase 0: Mandatory Target Profiling (`harness/core/profiler.py`)

Before hypothesis testing begins, `TargetProfiler` runs a deterministic baseline reconnaissance sequence through `ToolRunner` (preserving `ScopeGuard`, `ResourceGuard`, and `SHA256SUMS` evidence hashing):

- **URL targets:** `http_probe` (recon depth 2 + headers), `testssl` (for `https://`), `nmap -sV -Pn --top-ports 100`.
- **Host / Subnet targets:** `nmap -sV -Pn --top-ports 100` + `http_probe` (for single hosts).
- **WiFi targets:** `wifite2` passive audit.
- **Account targets:** `dns_email_audit` + `local_browser_audit`.
- **Local path targets:** `trivy fs --format json`.

### Artifacts & Resume Marker

- Writes **`target_profile.md`** (human-readable architecture narrative, ports/services table, detected tech stack, endpoints) and **`target_profile.json`** (machine-readable `TargetProfile` state) into the mission directory.
- `TargetProfile` tracks detected stack markers (38+ fingerprints across web servers, CDNs/WAFs, frameworks, BaaS, databases, and infra), auth surfaces, ports, endpoints, and parameters. Every `KEEP` iteration enriches `target_profile.json` so later waves are strictly better informed than earlier ones.
- Presence of a valid `target_profile.json` acts as the resume marker: restarted missions skip Phase 0 automatically.

---

## 2. 19-Area Coverage Matrix (`harness/core/coverage.py`)

`CoverageMatrix` persists per-mission area state in SQLite (`coverage_areas` table) across **19 assessment areas spanning 17 layers**:

- **Network & Transport:** `network-l3` (`network`), `ports-services` (`network`), `tls-posture` (`tls`), `lan-shares` (`lan_shares`), `db-exposure` (`database`)
- **Web, API & Tier-1/Tier-2 Playbooks:** `web-recon` (`web_recon`), `web-cve` (`web_cve`), `web-auth` (`web_probe`), `web-injection` (`web_sqli`), `api-surface` (`api_surface`), `subdomain-exposure` (`surface_exposure`), `side-door-portals` (`side_door`), `api-exhaustion` (`api_exhaustion`), `auth-logic-abuse` (`auth_fuzz`), `deep-exploitation` (`deep_exploit`)
- **Host, Wireless & Account:** `host-os` (`host_cve`), `wireless` (`wifi`), `account-posture` (`account_takeover`), `email-recovery` (`account_takeover`)

Each area transitions through `APPLICABLE` → `IN_PROGRESS` → `COVERED` / `PROVEN` (or evidence-based `NOT_APPLICABLE`, which can be promoted back to `APPLICABLE` when new HTTP/LAN assets appear). Breadth-first scheduling ensures every applicable area receives at least `min_tries_per_area` (default `3`) before deep drill-down.

---

## 3. Bounded Iteration Contract (`harness/core/orchestrator.py`)

Configured in `config.yaml` under `mission:`:

| Parameter | Default | Role |
|---|---|---|
| `min_iterations` | `50` | Counted-iteration floor before stagnation or queue drain may end the mission. |
| `max_iterations` | `60` | Hard iteration ceiling (loop is never infinite; raise for overnight campaigns). |
| `min_tries_per_area` | `3` | Minimum tries per applicable area before marking coverage depth satisfied. |
| `max_technique_tiers` | `4` | Maximum escalating tool/config genealogy tier per area. |
| `layer_stagnation_pivot_tries` | `4` | Consecutive discards on one layer before pivoting to another layer. |
| `global_stagnation_tries` | `25` | Zero-signal streak threshold (only honored once `min_iterations` is met). |
| `max_stagnation_escalations` | `3` | Livelock cap: total wave escalations on global stagnation / queue drain before the loop moves to reporting (emits `STAGNATION_ESCALATION_LIMIT`). |
| `profiling_enabled` / `profiling_iterations` | `true` / `5` | Phase 0 profiling toggle and step budget. |

- **Counted iterations** exclude `DUPLICATE_TRY` and `DEFERRED_RAM`.
- **Below `min_iterations`:** stagnation never stops the mission — instead it emits `STRATEGY_ESCALATED`, runs cross-seeding (`synthesize_followup_hypotheses`), and re-queues the shallowest coverage areas at `tier + 1` (`requeue_for_deepening`).
- **Hard stop dominators:** `max_iterations`, `default_max_hours` wall-clock cap, operator `Stop`, and `stop_on_objective_proof` (when enabled) always terminate cleanly.

---

## 4. Escalating Variations, Novelty & Binary-Availability Gates (`harness/core/planner.py`)

- **`TECHNIQUE_TIERS`:** Every layer defines an ordered, escalating genealogy of distinct tool + flag configurations (e.g., network top-100 → full TCP → `-sC -sV -O` → NSE vuln → IPv6 → UDP; web CVE KEV/misconfig → default-login → stack-tagged templates → bypass headers; auth fuzz bootstrap → GET-only BOLA oracle → mass assignment → logic abuse → stealth; Strix `start` → `status` → escalated standard scan → `collect`).
- **Binary-Availability Efficiency Gate:** `ToolAdapter.binary_available()` filters out missing binaries (including cached inner checks for `cybersec-kali` wrappers) before planning, eliminating exit-127 waste.
- **Novelty Gate:** Any LLM-proposed action whose `sha256(tool, target, normalized_args)` duplicates a prior mission try is rejected and replaced with the next unexecuted tier variation; if a layer's tier ceiling produces only duplicates, `CoverageMatrix.mark_layer_saturated()` closes it to prevent livelock.
- **Cross-Seeding Synthesis:** Discovered endpoints, parameters, open ports, tech-stack tags, and domains dynamically seed targeted follow-up hypotheses across web, API, auth, CVE, database, and LAN layers.

---

## 5. Experiment Ledger (`results.tsv`) & Typed Negative Constraints (`harness/core/autoresearch.py`)

- **`results.tsv` (`ResultsLedger`):** Append-only tab-separated ledger in the mission directory recording every counted iteration (`step`, `timestamp`, `area`, `tool`, `outcome_class`, `info_gain`, `decision`, `lesson`).
- **Typed Negative Constraints (`constraints` table):** Every `DISCARD` with a diagnosable failure maps via `derive_negative_constraint()` into one of six machine-checkable types — `WAF_LIMIT`, `BAD_FLAG`, `TIMEOUT_SCOPE`, `AUTH_WALL`, `DEAD_VECTOR`, `SCOPE_BOUNDARY` — injected into the planner context so failed patterns are not repeated.
- **Cross-Mission Priors:** At mission completion, `LearningRatchet` strips target-identifying strings (IPs, URLs, emails) and promotes technique priors to `~/.tools/playbook_memory.db`.

---

## 6. Inspection Endpoints

- `GET /api/missions/{mission_id}/profile` — Returns `TargetProfile` (`target_profile.json`).
- `GET /api/missions/{mission_id}/coverage` — Returns the live 19-area `CoverageMatrix` snapshot.
- `GET /api/missions/{mission_id}/artifacts/target_profile.md` & `.../results.tsv` — Downloads the profile report and experiment ledger.
