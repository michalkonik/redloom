# Capability contracts — what each tool can actually prove

Every tool description the orchestrator reads comes from one module, `harness/core/capability_contract.py`.
The rule it enforces: **a description may promise only what the code can deliver.** An over-claim costs a
whole campaign iteration (the tool runs, returns `NO_SIGNAL`, the hypothesis burns an attempt); an
under-claim is just as bad because it mis-ranks a tool that could have certified the finding. The
mechanisms themselves are all still in the code — only the descriptions are constrained.

Machine-facing entry points (the same strings reach the planner, the chat agent and `/api/brain`):

| function | consumed by |
|---|---|
| `contract_for_tool(name, auto_discovered=…)` | `markdown_brain.build_live_tool_catalog`, `runner._unmet_hard_needs` |
| `format_tool_catalog_for_prompt(...)` | `orchestrator`, `planner`, `chat_agent` (`_build_tool_catalog` / `build_enriched_tool_catalog`) |
| `precondition_glossary_text(only=…)`, `decision_rules_text()`, `render_runtime_facts(...)` | same prompts, so codes and rules are never explained twice in two places |
| `proof_ceiling_of(name)`, `canonical_tool_name(name)` | catalog row `[proves=TIER_X]` + relevance ranking, alias resolution in `planner.TECHNIQUE_TIERS` |

Alias spellings (`race`, `idor_matrix`, `ct_logs`, `oob`, `strix`, `jwt`, `smbmap`, `theharvester`, …) resolve
to the canonical contract through `_ALIASES`, so a proposal written with an alias never loses its contract.

---

## 1. What makes a finding (the Dual-Proof Standard)

The LLM never certifies anything. The only path from a tool run to a finding is
`DeterministicVerifier.verify_candidate(candidate, result, *, hypothesis_id, mission_id, mission_dir)`, and a
finding exists **iff**

1. the tool put a `verifier_type` into its candidate, **and**
2. that type has a branch in `DeterministicVerifier.DISPATCHED_VERIFIER_TYPES` (18 types), **and**
3. the candidate carries the fields that branch demands (e.g. `sqli_data_read` needs a non-empty
   `parameter` **and** a `dbms_banner` or `extracted_marker`; `http_auth_bypass_diff` needs
   `verified_access` or a 200 plus ≥3 `leaked_marker` hits).

Anything else is *evidence*: useful input to the next tool, zero findings by itself.

| ceiling | meaning | reward relevance |
|---|---|---|
| `TIER_A` | demonstrable impact (read another identity's data, executed POC, certified OOB callback) | what `benchmark.py::_is_verified_tier_a` accepts |
| `TIER_B` | exposure / advisory posture (open port, KEV CVE, secret match, weak TLS) | usually below a bounty bar that demands impact |
| `NONE` | evidence-only tool — it cannot produce a finding at all | never the last step of a hypothesis |

`CERTIFIABLE_TIER_A` / `CERTIFIABLE_TIER_B` in the contract module are the authoritative sets; the row marker
`[proves=TIER_X]` in the prompt is derived from them, so ranking and prose cannot drift apart.

### Dead ends today (mechanism present, no verifier branch)

These `verifier_type` strings are emitted by real tools but have no rule, so their candidates are dropped
(`NO_DISPATCH_BRANCH`). They are listed in `UNCERTIFIABLE_TODAY` and named in the tools' own descriptions —
kept visible on purpose, because the tools *do* produce output worth reading by hand.

| emitted `verifier_type` | emitted by | what to do instead |
|---|---|---|
| `jwt_config_audit`, `jwt_weak_secret`, `jwt_auth_bypass` | `jwt_tool` adapter | read the emitted analysis + modified tokens, then prove the bypass with `autorize_engine` / `auth_fuzz` |
| `api_schema_error` (+ per-check dynamic variants) | `schemathesis` adapter | treat the failing cases as a work queue for `auth_fuzz` / `race_engine` |
| `whitebox_callgraph_sink` | `whitebox_audit` (vulnhuntr path) | the same adapter's `secret_or_sast_match` path *is* certifiable at TIER_B |
| `autorize_diff` | `autorize_engine` fallback for variants classified outside BOLA/BFLA/MA/MISSING_AUTH | read the ALLOW/DENY matrix yourself; the four classified classes do certify |

`file_read_sha256` is the mirror case: a verifier rule exists, no tool emits it yet.

---

## 2. Contract surface

`proves` is what the catalog ranks by (`relevance()` = TIER_A 3, TIER_B 2, NONE 1), so an unreachable claim
would out-rank real certifiers — that is the bug class the tests in `tests/test_capability_contract.py` pin.

| tool | `proves` (verifier type → ceiling) | `needs` first | cost |
|---|---|---|---|
| `api_exhaustion` | `account_posture_exposure`→B `exposed_port_or_service`→B | `target_reachable`, `waf_clear` | one spaced request per step until a limit or budget cap trips; the request count is yours to cap |
| `auth_fuzz` | `bola_cross_identity_diff`→A `mass_assignment_readback`→A `logic_abuse_readback`→A | `target_reachable`, `session_identity`, `second_identity` | 20-300 requests, ~30-180 s |
| `autorize_engine` | `bola_cross_identity_diff`→A `mass_assignment_readback`→A `http_auth_bypass_diff`→A | `target_reachable`, `session_identity`, `second_identity`, `captured_identity_labels`, `write_consent` | bounded by --max-requests/--budget-s/--rps; dozens of replays per template |
| `browser_crawler` | — | `target_reachable` | 30-300 s, dozens-100s of requests, heaviest built-in after the sub-harnesses |
| `db_client` | `db_direct_access`→A | `target_reachable` | 1-10 s per probe |
| `deep_profiler` | `cve_kev_match`→B | `target_reachable` | 5-25 requests, ~10-40 s |
| `dns_email_audit` | — | `egress_allowed` | seconds-minutes, no target load |
| `gitleaks` | `secret_or_sast_match`→B | `local_source` | 5-60 s |
| `hexstrike_ai` | — | `binary_present`, `target_reachable` | seconds-minutes per invoked tool; keep the idle auto-shutdown in mind |
| `http_probe` | — | `target_reachable` | 1-5 requests, ~2-30 s |
| `http_replay` | — | `mission_capture_nonempty`, `target_reachable` | one attempt per call, seconds |
| `httpx` | — | `target_reachable` | fast, one request per host |
| `js_reverse` | — | `target_reachable` | 10-60 s, downloads bundles |
| `jwt_tool` | — | `jwt_in_hand` | config audit ~5 requests; HMAC wordlist = hundreds of requests, budget it explicitly |
| `netexec` | `http_auth_bypass_diff`→A `exposed_port_or_service`→B | `lan_scope_authorized`, `target_reachable` | 10-60 s per host |
| `nmap` | `exposed_port_or_service`→B `cve_kev_match`→B | `target_reachable` | top-ports ~40 s/host on external bug-bounty targets (clamped); full sweep minutes-hours |
| `nuclei` | `cve_kev_match`→B | `target_reachable`, `waf_clear` | 100-5000 requests depending on --tags |
| `oast_daemon` | `oob_callback_confirmed`→A | `oast_listener_live`, `egress_allowed`, `injection_surface_known`, `session_identity` | bounded by --budget-s / --poll-window-s / --handshake-s; one listener per mission, one request per canary plant |
| `poc_sandbox_exec` | — | `mission_capture_nonempty`, `target_reachable` | one attempt per call; script-dependent |
| `race_engine` | `race_state_diff`→A | `target_reachable`, `state_changing_endpoint`, `write_consent`, `waf_clear` | --n streams in one RTT plus read-backs, capped by --max-requests/--budget-s |
| `schemathesis` | — | `openapi_spec`, `session_identity`, `waf_clear` | hundreds-thousands of requests; set --rate-limit and --budget-s explicitly |
| `semgrep` | `secret_or_sast_match`→B | `local_source` | 10-120 s |
| `shannon` | `shannon_exploit_verified`→A | `local_source`, `docker_available`, `ram_headroom`, `target_reachable` | 10-45+ min, container + Temporal |
| `side_door_probe` | `exposed_port_or_service`→B | `target_reachable` | 30-120 requests, ~15-60 s |
| `sqlmap` | `sqli_data_read`→A | `injection_surface_known`, `target_reachable`, `waf_clear`, `session_identity` | 50-1000+ requests, 1-10 min per parameter |
| `strixctl` | `strix_poc_validated`→A | `docker_available`, `ram_headroom`, `egress_allowed`, `target_reachable` | 10-40+ min, container, dozens-100s of requests |
| `surface_intel` | `http_auth_bypass_diff`→A `exposed_port_or_service`→B | `target_reachable`, `egress_allowed` | 10-200 lookups, ~10-60 s |
| `testssl` | `tls_crypto_weakness`→B | `target_reachable` | 30-180 s per endpoint |
| `trivy` | `cve_kev_match`→B | `local_source` | 20-120 s |
| `whitebox_audit` | `secret_or_sast_match`→B | `local_source` | 1-5 min on a medium repo |
| `wifite2` | `wifi_lease_connectivity`→A `account_posture_exposure`→B | `lan_scope_authorized` | minutes and intrusive |

⚠ would mark a `proves` claim with no verifier branch; today none are marked, because every remaining claim
is dispatched *and* emitted by the adapter or tool module that runs it. One deliberate exception, allowlisted
in `tests/test_capability_contract.py::_VERIFIER_NORMALIZED_TYPES`: `oast_daemon` claims
`oob_callback_confirmed`, which no tool source contains because the tool emits
`oob_callback_unverified` and the *verifier* renames it once a recomputable canary match is proven.

Ordering note: the catalog sorts by `(not ready, category, -relevance, name)`, so relevance ordering holds
**within** a category/section, not globally.

---

## 3. Preconditions (`needs`)

`needs` codes are defined once in `PRECONDITIONS`; every entry states the condition and what to do **if unmet**
(a test enforces that shape). `precondition_glossary_text(only=…)` emits only the codes actually referenced by
the rows in the current prompt, so the glossary never explains tools the model is not being offered.

---

## 4. Pre-execution fast-skip: the exact eligibility rule

`MissionRunner.execute()` checks, in this order: dropped-builtin-arg report → WAF cooldown → unavailable-tool
cache → **contract fast-skip** → real availability probe → spawn.

A call is skipped before spawning a process only when *all* of these hold:

* the tool is listed in `runner.SKIP_FACT_RULES` (today: `oast_daemon`, and only for `--mode poll|events`);
* the required fact codes are **measured false** — `_fact_is_false` accepts `False` or the strings
  `false` / `0` / `no`;
* the contract itself declares those codes in `needs`.

`error_kind="PRECONDITION_UNMET"`, `exit_code=0`, `duration_s=0.0`, `raw_stderr="precondition unmet: <codes>"`,
and no process is created. The orchestrator charges `hypothesis.attempts + 1` (flipping the hypothesis to
`EXHAUSTED` at `max_attempts`) but takes no campaign iteration and credits no coverage — the same accounting
as `TOOL_UNAVAILABLE` / `WAF_COOLDOWN`.

**An absent fact is UNKNOWN, and UNKNOWN never skips** (`test_unknown_facts_never_skip_a_tool`). Today the
orchestrator publishes exactly two facts, `oast_listener_live` and `oast_canaries_registered`
(`orchestrator._runtime_facts`); everything else stays advisory prose. The asymmetry is deliberate: a wrong
skip costs a finding, wrong prose only costs one visible, learnable iteration.

---

## 5. Flags the runner owns — never propose them

`--mission-dir`, `--mission-id`, `--tools-root` are injected by the runner, and `--allow-write` is supplied by
the runner only when scope allowlist `allow_intrusive` **and** program writes **and** mission writes are all
true (adapters with `auto_grant_write` hide it from `arg_contract` and strip it if the model passes it). A
test (`test_prompt_never_asks_the_model_for_runner_owned_flags`) fails if any contract prose tells the model
to pass one.

---

## 6. Accepted-but-inert arguments

The mechanism stays; the hint must not promise an attack angle the code lacks
(`test_planner_tier_rows_do_not_promise_inert_arguments` pins hint + prose together).

| tool | argument | reality |
|---|---|---|
| `http_probe` | `--mode headers/auth_diff/idor_check/sqli_check/api_enum`, `--depth`, `--stealth`, `--attempt` | only `--mode recon` + `GET` has code behind it (robots.txt + same-host JS-chunk mining); every other mode sends one plain GET and emits no candidates |
| `db_client` | `--check-banner`, `--attempt` | arguments go verbatim to the resolved client binary; a real client argv (host/port/user/query) is what produces output |
| `netexec` | `smb --signing` | not a netexec flag (usage error); `smb --shares` is |
| `wifite2` | `--passive-audit` | not a wifite flag (usage error) unless real wifite arguments are supplied |
| `dns_email_audit` (+ `local_browser_audit`, `theharvester`, `sherlock`, `breach_check`) | `--check <anything>` | launcher has no implementation module behind it, so every invocation exits 2 |
| `sqlmap` | `--param` | sqlmap takes `-p` / `--data`; there is no `--param` flag |

---

## 7. Changing a contract

1. Edit `CONTRACTS` (or `PRECONDITIONS` / `decision_rules_text`) — never duplicate the prose in the consumer.
   The module must keep importing nothing from `harness` (AST-enforced) so `runner` and `markdown_brain` can
   both use it.
2. A new `proves` claim needs (i) a `DISPATCHED_VERIFIER_TYPES` branch and (ii) code that emits that
   `verifier_type` from the adapter *or* the tool module the adapter launches.
3. If a verifier renames a type on the way to a finding, add it to `_VERIFIER_NORMALIZED_TYPES` in the test
   instead of loosening the check.
4. Run: `.venv/bin/python -m pytest tests/test_capability_contract.py
   tests/test_markdown_brain_and_reasoning.py -q -p no:randomly -p no:cacheprovider`.
