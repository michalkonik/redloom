# Deep Iterative Campaign Loop — architecture plan

Status: approved for implementation by Chief of Staff, 2026-12-12.
Note: the Claude Code architect lane was unavailable on this rig at plan time
(`claude -p` returned "Not logged in"); this plan was authored by the coordinator
and should be re-validated through the Claude lane once it is authorized.

## Problem

The harness stops too shallow: one seeded template of 2–5 hypotheses per command
type (~7–12 tools), `max_hypothesis_attempts = 3`, `max_synthesis_rounds = 3`,
and a stagnation break at 9 zero-signal tries. There is no target-profiling phase,
no coverage bookkeeping, and no iteration floor — so a mission can report "no issues
found" after one shallow pass.

## Requirements (operator)

1. Phase 0: profile the target, document architecture + tech stack as an artifact.
2. Enumerate ALL plausibly vulnerable areas and check them one by one (coverage matrix).
3. Per area: very different test variations, escalating across network layers,
   sophisticated tools with diverse configurations.
4. Loop adapted from Karpathy's autoresearch program.md: bounded, **>= 50 iterations**,
   every iteration smarter via lessons/ledger from previous ones. Persistent ledger
   (like `results.tsv`), keep/discard ratchet (already exists), no early "nothing
   found" stop, strategy escalation when ideas run dry.

## Architecture

### New modules

- `harness/core/coverage.py`
  - `AREA_CATALOG`: 14 areas mapped to planner layers: network-l3, ports-services
    (`network`), tls-posture (`tls`), web-recon (`web_recon`), web-cve (`web_cve`),
    web-auth (`web_probe`), web-injection (`web_sqli`), api-surface (`api_surface`),
    db-exposure (`database`), host-os (`host_cve`), lan-shares (`lan_shares`),
    wireless (`wifi`), account-posture + email-recovery (`account_takeover`).
    Each area declares `applies_to` target kinds (url/host/subnet/wifi/account).
  - `CoverageMatrix(store)`: init from target kind + evidence, per-area status
    (`APPLICABLE / IN_PROGRESS / COVERED / NOT_APPLICABLE / PROVEN`), `tier_tested`,
    `tries`; `register_try()`, `next_shallow_area()`, `mark_not_applicable(reason)`
    (revisitable), `snapshot()` for context/API/report. Persisted in SQLite
    `coverage_areas` (survives restart/resume).
- `harness/core/profiler.py`
  - `TargetProfiler.profile(...)`: deterministic Phase 0 executed through the
    ToolRunner (so ScopeGuard/ResourceGuard/evidence stay enforced):
    URL -> `http_probe recon` + `testssl` (https) + header/tech fingerprint;
    host/IP -> `nmap -sV` service discovery; SSID -> passive WiFi audit;
    domain -> DNS/email audit. Steps count as mission steps.
  - Outputs: `target_profile.md` (human doc: architecture narrative, ports/services
    table, tech stack, applicable vs N/A areas with evidence) + `target_profile.json`
    (machine-readable) in the mission dir; assets + `tech_stack` rows in MissionStore;
    coverage matrix initialized/evidence-N/A-marked; UI event `target_profiled`.
  - Optional LLM architecture narrative (router role `orchestrator`), deterministic
    fallback when the router is absent. Resume skips profiling when the JSON exists.

### Loop changes (`orchestrator.py`)

- New `PROFILING` phase before the hypothesis loop (once; resume-aware).
- **Iteration floor**: `mission.min_iterations` (default 50). Counter = recorded
  tries excluding `DUPLICATE_TRY`/`DEFERRED_RAM`. While below the floor:
  - stagnation never breaks; it emits `STRATEGY_ESCALATED` and re-queues the
    shallowest coverage areas at technique tier + 1 (`requeue_for_deepening`);
  - queue drain never breaks; it runs cross-seeding + re-queue instead;
  - wall-clock budget and operator stop still dominate (floor miss is recorded in
    the report). `stop_on_objective_proof` keeps its early-stop semantics.
- **Campaign ledger**: `campaign_ledger.tsv` in the mission dir — one line per try
  (step, time, area, tool, outcome, info-gain, KEEP/DISCARD, lesson) — the
  `results.tsv` analogue from Karpathy's program.md; injected summary feeds the
  final report.
- Coverage matrix updated after every try; coverage snapshot + iteration counter
  injected into the compiled planner context ("each loop smarter").

### Planning depth (`planner.py`)

- `TECHNIQUE_TIERS`: per layer, a flat escalating genealogy (4–7 configs/layer,
  tier-indexed): e.g. network: top-100 sV -> full TCP sweep -> -sC -sV -O ->
  vuln scripts -> IPv6 -> UDP top-100 -> discovery+nse broad; web_cve: kev/misconfig
  -> exposure/default-login -> router/iot -> profile tech-tagsets -> severity
  critical,high with bypass headers -> websockets/sse; injection tiers move from
  boolean -> error-based -> time-based -> stacked -> encoding/normalization bypass;
  auth tiers: headers/auth-diff -> IDOR sequences -> cookie/JWT flags -> method
  enumeration -> unauth-diff on every discovered endpoint; api-surface: common API
  paths/openapi/swagger -> GraphQL introspection -> versioned endpoints -> verbose
  errors. Deterministic plan indexes by `(hyp.tier, attempt_idx)` so variation is
  mechanical, not opportunistic.
- Seeds one hypothesis per APPLICABLE coverage area after profiling (tier 1).
- `requeue_for_deepening(...)`: areas with `tries < min_tries_per_area` or
  `tier_tested < max_technique_tiers` get fresh tier+1 hypotheses (priority decays
  by coverage so shallowest uncovered areas always get checked first).
- Cross-seeding (`synthesize_followup_hypotheses` v2): endpoints -> auth/injection/
  api-surface hypotheses; tech stack -> stack-tagged CVE + host-OS checks; DB ports ->
  db-exposure; HTTP(S) ports -> web areas; SMB/NFS -> lan-shares; mail domain ->
  email-recovery. Learner now also stores discovered endpoints/params as assets
  (type `endpoint`/`param`) so cross-seeding has durable inputs.
- Novelty gate: planner rejects an LLM action whose command hash duplicates ANY
  prior mission try and falls back to the next deterministic tier variation.

### Config (`config.py` / `config.yaml`)

- `mission.min_iterations: 50`, `mission.min_tries_per_area: 3`,
  `mission.max_technique_tiers: 4`, `mission.profiling_enabled: true`,
  `mission.chat_max_iterations: 30` (chat-agent deep mode; was hard-coded 10).
- Legacy knobs stay valid; budget (`default_max_hours`) unchanged.

### Surfaces

- `program.md`: new Section 8 "Deep Iterative Campaign Loop" (policy text).
- `server/app.py`: `GET /api/missions/{id}/profile`, `GET /api/missions/{id}/coverage`,
  mission detail gains `iterations` / `iteration_floor` / `floor_reached`.
- `reporting/exporter.py`: report gains Target Architecture Profile, Coverage Matrix,
  and Campaign Ledger Summary sections (optional args, back-compatible).
- `chat_agent.py`: default loop raised to 30 with per-tool escalating config
  rotation in the deterministic fallback.

### Tests (`tests/test_deep_loop.py`, deterministic, no LLM)

Profiler artifacts + assets; coverage persistence/resume; tier genealogy uniqueness;
iteration floor forces >= floor tries despite stagnation; ledger line count;
cross-seeding dedupe; duplicate-command novelty gate not counting toward floor;
new API endpoints; config defaults.

### Karpathy-loop mapping

| autoresearch principle | harness adaptation |
|---|---|
| fixed experiment budget, never stop early | iteration floor >= 50 (bounded, not infinite) |
| results.tsv ledger | campaign_ledger.tsv |
| keep/discard ratchet | existing LearningRatchet (kept) |
| never "nothing found" stop | stagnation => strategy escalation + re-queue |
| re-read state for new angles | coverage snapshot + lessons in every context |
| advance on improvement | PROVEN areas mark coverage; priors promoted at end |
