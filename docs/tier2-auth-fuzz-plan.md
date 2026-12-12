# Angle 2.1 Authenticated Logic Abuse & BOLA — implementation plan

Status: authored by Chief of Staff 2026-12-12. Claude-architect re-validation PENDING
(headless `claude -p` on this rig returns "Not logged in"; interactive login fixes it —
AGENTS.md rule 4 wants architecture validated through that lane).
Inputs: owner playbook Angle 2.1; research brief `notes/research-2-1-auth-fuzzing.md`
(incl. section 0 Gambit primary-source dissection); live recon of
app.intothecryptoverse.com on 2026-12-12 (see docs/tier2-auth-fuzzing.md §Target notes).

## Why (threat model)

Gambit Sept-2026 campaign: agents register cheap accounts, traverse authenticated
state machines with valid sessions (WAF sees legitimate traffic), substitute object
identifiers (BOLA), inject mass-assignment fields, and abuse checkout funnels;
600k+ card records, ~$25/target, access in hours. Detection/remediation clocks are
calibrated for humans; our harness must reproduce the same authenticated probing at
agent speed, deterministically, without destroying target data.

## Architecture

### New built-in tool `harness/tools/tier2_auth.py` (Python httpx, zero external binaries)

Modes (shared output contract `{endpoints, params, assets, candidate_findings, signals}`,
shared helpers from tier1_surface: bounded 2 MB reads, monotonic deadline, scope filter):

1. `bootstrap` (RiskLevel.MEDIUM — registration writes)
   Identity broker. Acquisition order, cheapest-first:
   a. operator env creds (`BH_AUTH_TOKEN_A/B`, `BH_AUTH_USER_A/BH_AUTH_PASS_A[/B]`,
      optional `BH_AUTH_LOGIN_URL`/`BH_AUTH_REGISTER_URL`);
   b. OpenAPI-driven discovery (openapi.json/yaml + docs paths) -> register/login
      paths + body schema;
   c. candidate vocabulary (JSON then form; captcha-aware skip; Firebase
      identitytoolkit shapes with JS-harvested `AIza…` key as one candidate family);
   d. on success: two identities (A owner, B cross-tenant) persisted to a state file
      (0600, atomic tmp+rename, default `$BH_AUTH_STATE_DIR/<sha8(origin)>.json`,
      /tmp default) because tool processes are one-shot.
   Token NEVER appears in signals/reports — only `token_fingerprint` (sha8).
   Failure emits `auth_mode:"unavailable"` + machine-readable `reason`
   (registration_closed|captcha|verification_required|no_endpoint|error) — not a finding.

2. `bola` (RiskLevel.LOW — GET-only oracle)
   Two-identity differential oracle over object-shaped endpoints:
   - object-URL sources: `--endpoints` (planner-supplied known endpoints) else auto:
     JS route mining + ID harvesting from A-readable list endpoints (keys id,_id,uuid,
     slug,key,code) + identifier enumeration (id±1) as cheap follow-on;
   - per object URL: GET as A (owner baseline) / as B (cross-tenant) / anonymous;
   - oracle: B 200 + body≈owner body (normalized similarity ≥ 0.92) + anon protected
     => `bola_cross_identity_diff` TIER_A candidate; anon 200 with same body => public
     (no finding); B 401/403 => secure; B 200 different body => enumeration note.
   - GET-only; DELETE/PUT/POST never fired by this mode (Gambit lesson: agent cleanup
     destroyed 180 tables; we are detectors, not destroyers).

3. `mass_assign` (RiskLevel.MEDIUM, `--allow-write`)
   Owner-scoped write tests on profile/me/settings-shaped endpoints (own object only):
   vocabulary role/is_admin/isAdmin/is_verified/verified/balance/price/status/
   tenantId/ownerId/permissions; PATCH/PUT with JSON; READ-BACK GET required — value
   must actually change (silent-ignore = no finding); restore original value after
   (restore status recorded). => `mass_assignment_readback` TIER_A candidate.

4. `logic_abuse` (RiskLevel.MEDIUM, `--allow-write`)
   Generic-but-conservative: coupon endpoints (path ~ coupon|discount|promo): same
   code applied twice (same identity) and cross-identity replay; cart/checkout shapes:
   quantity -1/0, price/amount 0.01 tampering, read-back of totals where shape allows.
   Every URL must match the checkout vocabulary AND originate from discovery; no blind
   POST storms. Candidates reuse existing verifier types with recorded proof.

Budgets (from research brief §7): bootstrap ≤25 req, bola ≤3×25 object-URLs,
mass_assign ≤6 fields × (set+readback+restore), logic ≤30 req; monotonic
`--budget-s` deadline (default 105 s < 120 s executor kill) with `deadline_partial`
signal, pacing pause under `--stealth`.

### Wiring

- `harness/adapters/auth.py`: `AuthFuzzAdapter` (name `auth_fuzz`, layer `auth_fuzz`,
  runs on harness interpreter, `binary_available` True; parse contract identical to
  tier1 adapters). Registered in `registry.py`.
- `coverage.py`: AreaSpec `auth-logic-abuse` (layer auth_fuzz, priority 93, url).
- `planner.py`: TECHNIQUE_TIERS["auth_fuzz"] escalating genealogy
  (bootstrap → bola → bola attempt2 w/ --endpoints from discovery → mass_assign
  --allow-write → logic_abuse --allow-write → bola --stealth);
  HYPOTHESIS_TEMPLATES seed "Exercise authenticated logic abuse (BOLA oracle,
  mass assignment, checkout tampering)" priority 94 for URL targets; planner prompt
  note (auth state persists across tool invocations in the state file; bootstrap
  first).
- `autoresearch.py`: ALL_ASSESSMENT_LAYERS += auth_fuzz.
- `verifiers.py`: two new deterministic TIER_A verifiers with strict evidence fields:
  `bola_cross_identity_diff` (requires owner_status 200, attacker_status 200,
  unauth_status 401/403, similarity ≥0.9 recorded) and `mass_assignment_readback`
  (requires readback_confirmed + field/baseline/new recorded). Unknown/missing
  evidence => no verified finding (false positives die here, per reviewer doctrine).

### Tests (deterministic, no live network) `tests/test_tier2_auth.py`

Fake-client unit tests: bootstrap discovery order + form fallback + Firebase shape +
env-cred path + unavailable reasons; oracle classification matrix (BOLA / secure /
public / enumeration / deadline-partial); mass-assign read-back incl. silent-ignore
and restore; coupon replay; token never in stdout JSON; state-file round-trip;
verifier acceptance/rejection for the two new types.

### Live validation sequence (cannot damage production)

1. Local synthetic vulnerable lab (throwaway FastAPI app on 127.0.0.1: open register,
   per-user notes API with BOLA, PATCH profile with mass-assignable `role`, coupon
   endpoint with replay) — exercises the FULL chain end-to-end, expects the exact
   expected findings set. Proves tools work.
2. Real target https://app.intothecryptoverse.com/ GET-only pass (bootstrap
   attempt, bola auto-discovery): expected outcome = auth-gate behavior documented
   (401/403 envelope fingerprints, Firebase-shaped identity, graceful
   auth_mode:unavailable) — validates behavior + safety, not findings, since the
   production identity provider is not self-registerable for the agent (bundle key
   rejected by identitytoolkit; JWT validated at Vercel edge).
3. Optional owner extension: supply `BH_AUTH_*` creds for ITC to unlock a full
   real-target oracle pass (future run, no code change needed).

### Work packages

A (mechanical, local agents): docs prose; planner prompt text; test scaffolding.
B (judgment, this agent): tool implementation, oracle/similarity logic, identity
broker, verifier additions, live validation.
Review lane: team-reviewer pinned to a router model (local-model rule), findings
triaged before merge. One PR to main.

### Acceptance checklist

- [ ] 82 existing tests + new suite green
- [ ] local lab run yields the exact expected BOLA + mass-assign + coupon findings
- [ ] real-target pass is read-only, no 5xx, no tokens in any output artifact
- [ ] verifier rejects evidence-poor candidates (unit-tested)
- [ ] review lane ran, Majors/Blockers closed
- [ ] one PR open to main with plan doc + tool + adapters + wiring + tests + docs
