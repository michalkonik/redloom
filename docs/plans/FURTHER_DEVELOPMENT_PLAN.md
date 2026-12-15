# Redloom — further development plan (2026-12-15)

Input: 6 validation missions (BP-0002 Allegro ×3 iterations, BP-0003 DECATHLON, BP-0004 ITC,
BP-0005 CERT Polska/mSzyfr), the TASK-16 race engine, the TASK-18 OAST engine, and a grounded
external architecture/economics review of the code as it stands.

Goal, in the operator's words: **no technical issues with tools and integrations, better and
cheaper orchestrator decisions, and eventually a paid bounty.**

## P0 — correctness of proof (a false finding is worse than no finding)

1. **Close the OOB certification gap.** `oob_callback_confirmed` currently checks the canary *shape*,
   allowlists candidate metadata and that `raw_interaction` is non-empty. It never re-derives the
   match from the delivered record. Add a rejection table (each case must yield `None`):
   unrelated non-empty object; truthy scalar; `raw_interaction.protocol` conflicting with the claim;
   label present in the claim but absent from the record; canary belonging to another mission;
   DNS-only evidence presented as HTTP execution; a real other-tenant capture. Derive
   `matched_label`/`payload_type`/`protocol` from the **record**, treat claim fields as intent only.
   (`harness/core/verifiers.py:284+`)
2. **Stop truncating serialized JSON.** `record_oob_event` slices at 20 000 chars, which can persist
   invalid JSON that later parses as nothing. Store the raw blob plus a separate bounded summary.
   (`harness/core/memory.py:1444`)
3. **One evidence interpretation.** `classify_interaction` → `match_canary` → verifier scan the same
   record three times with three different field assumptions (`remote` vs `remote-address`). Share one
   extractor; delete the duplicates.
4. **Ownership of processes.** Only signal a pid whose `/proc/<pid>/cmdline` is our client (done in
   `196ed92`); extend the same rule to every stop path and report survivors, never assume success.
5. **Byte-exact log tailing.** `_iter_new_records` mixes byte offsets with decoded text positions
   (universal newlines, `splitlines()` seeing separators inside JSON strings, same-length UTF-8
   replacement). Track bytes, decode complete lines only, and test a torn line + split multibyte +
   CRLF fixture.

## P1 — orchestrator economics (spend the budget where bounties live)

Score: `S(a) = ((κ·p0 + k)/(κ + n)) · Σ_j q_j·V_j + λ_I·E[ΔI_a] − λ_t·E[T_a] − λ_r·E[R_a]`, i.e.
posteriors from observed outcomes, not from menu weights, minus time and rework.

1. **Bound the planner's response and retry once.** 28 of 284 planner calls were truncated at
   `finish=length`; a truncated decision today becomes a dropped action or a re-plan. Cap the
   defensive planner response and allow at most one two-request retry, then move on.
2. **Adapter intent validation before launch** as a policy outcome, not a mid-run failure: an
   orphan flag (`--endpoints`, `--field`, `--focus <text>`) should produce a visible
   `DECISION_ARGS_DROPPED`/`POLICY_REJECT` (the mechanism exists since `e62535b`) — plus a generic
   guard in `_sanitize_builtin_args` that drops the whole `--flag value` pair when the value is
   rejected.
3. **Stop the public phase on evidence or budget.** Thinness = both known public components observed
   conclusively + zero certificates + checklist exhausted. Budget = first of **12 distinct evaluable
   checks / 60 public requests / 10 minutes**. BP-0005 burned 273 tries and 0 findings on a thin
   static+Matrix surface: exactly the case this rule exists for. Route the remaining coverage to
   operator review instead of more requests.
4. **Cost ledger.** One row per physical model request and per physical tool attempt, joined by
   mission/step/decision, charged `λ_t·T + λ_r·R`. Expose three metrics on the dashboard: planner
   first-pass failure rate, public budget spent since the last durable evidence, realized net value
   per mission hour.
5. **Context efficiency.** 45 `MISSION_COMPACTED` events and 4 `TOOL_DUPLICATE_BLOCKED` rejections
   in one mission; keep novelty outside compaction and bound the assembled prompt.
6. **Reward-weighted layer selection** (shipped in `ea73dcd`, needs the numbers finished): clamp
   infra layers (`network` 95 → 60, `tls`) on `owner_type=external_bug_bounty`, keep `nmap` seeding
   ≤ 40, and let `arg_contract()` steer reward attributes so `--focus` style intents survive.

## P2 — chained attack playbooks (deterministic executes, LLM proposes, evidence decides)

Ten playbooks to encode as planner recipes, ranked for thin public surfaces:

1. **Authenticated differentials** — ≥2 identities × ≥3 endpoints × ≥2 representations, looking for
   IDOR/BFLA and role-boundary breaks (needs credentials; ITC `lite`→`pro` is the archetype).
2. **Single-write expansion** — one canary per attempt, then read the effect back; the only safe way
   to expand write-paths on production bounty targets.
3. **Cache / transformation poisoning** — `S(presented) == S(stored) && S(poisoned) != S(original)`
   with an attacker-only cache key.
4. Race for balance/inventory/coupon (TASK-16 engine is ready: `e97c88e`).
5. Business-logic A/B differentials. 6. GraphQL depth/batch/cost. 7. OAuth/redirect/SAML/OIDC state
   reuse. 8. Webhook/queue replay + idempotency across ≥2 deliveries. 9. Upload
   extension/MIME/parser divergence. 10. CMS version + route + known-behaviour (TASK-19).

Deterministic code owns scope, budget, id normalisation, representation equivalence, canary matching,
evidence and stop rules. The LLM owns hypothesis generation and ambiguous evidence reading.

## P3 — remaining backlog tasks

* **TASK-19** `harness/tools/patch_diff_hunter.py`: `PackageVersion` nodes from `deep_profiler`,
  `advisories`/`patch_candidates` tables, recorded OSV/GHSA fixtures, version-boundary classification
  including `1.4.0-rc1`; live lab = a deliberately old local service.
* **TASK-17** Phase-3 exploit gate: `tests/test_phase3_exploit_gate.py` against the local crAPI
  (`127.0.0.1:18888`) and Juice Shop (`127.0.0.1:18082`); oracles ≥1 BOLA, ≥1 BFLA, ≥1 mass
  assignment, ≥1 JWT/config flaw, ≥1 concurrency win, all TIER_A with transcripts, **0 false
  positives**; append the row to `benchmarks/scoreboard.tsv`, run `harness bench --suite quick`.
* **Iteration 7 on a fresh brief** (BP-0001 HackenProof *Trustee Plus* is the last unused vault
  brief) — the first mission that runs with the fixed OAST engine and the batched core/adapter
  changes; the server must be relaunched to load `harness/core/*`, `harness/adapters/*`.
* **Targeted re-look at `/_synapse/admin/*` on BP-0005** with the new evidence rules — the most
  promising lead of that mission produced 0 findings, which is now suspect.

## P4 — hygiene and environment

* 3 known-baseline test failures (`test_deep_loop_soak`, `test_qwen38_ux_socratic_interview`,
  `test_unlimited_loop_and_session_audit`) and 2 `secret-sweep` failures caused by a missing external
  binary — vendor it, add an onboarding step, or `pytest.skip` when absent.
* Full-suite confirmation run is due (last green baseline: 444 passed / 374.88 s; since then
  `ea051a1`, `196ed92` and the strix `BH_STRIX_SKIP_RESOURCE_GUARD` fix landed).
* Triage the recorded `exit=1 SYNTAX_OR_ENV_ERR` families (jwt_tool `[-h]` probe, nuclei, race_engine,
  hosthdrs, secretfinder, wafw00f) — decide per tool whether it is an env gap or an adapter contract
  issue; re-attribute the `AUTHZ_DENIED` family before touching `harness/core/runner.py`.
* Make the proposal unable to choose `--mission-dir` / `--mission-id` / `--tools-root` (the adapter
  injects them; a proposal-chosen value changes mission context and the listener executable).
* DSH pattern adoption + chat-UI redesign remains open (lightweight execution, context efficiency,
  one-status-screen observability: alive / registration established / evidence moving, with
  registration generation and age).
