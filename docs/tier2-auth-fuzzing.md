# Angle 2.1 — Authenticated Logic Abuse & BOLA (Tier-2 built-in probes)

Implementation of the 2026 playbook Angle 2.1 for the bounties-hunter harness:
deterministic, always-available Python probes (`harness/tools/tier2_auth.py`,
httpx only, no external binaries) reproducing the authenticated-agent attack
chain documented in the Gambit Security Sept-2026 campaign (agents register
cheap accounts, walk the authenticated state machine with valid sessions,
substitute object IDs, inject privileged fields, replay coupons; ~$25/target,
600k+ card records breached). Design + rationale: `docs/tier2-auth-fuzz-plan.md`;
research brief with primary-source dissection: `notes/research-2-1-auth-fuzzing.md`
(coordinator workspace).

## Modes

| mode | risk | what it does |
|---|---|---|
| `bootstrap` | INTRUSIVE tier (`--allow-write`) | Identity broker. Order: operator env creds -> OpenAPI schema discovery -> JS-bundle route/API-key mining -> register/login candidate vocabulary (JSON, form, Firebase identitytoolkit shapes). Registers TWO identities (A owner, B cross-tenant). Persists to a 0600 state file (one-shot tool processes share it). |
| `bola` | LOW, GET-only | Two-identity differential oracle: per object URL, GET as A / as B / anonymous. B=200 + body≈owner body (similarity ≥ 0.92, volatile JSON keys stripped) + anonymous protected (401/403/3xx) => `bola_cross_identity_diff`. Anonymous sees same body => public, no finding. B denied => secure. Never fires DELETE/PUT/POST (Gambit lesson: agent "cleanup" destroyed 180 tables). |
| `mass_assign` | INTRUSIVE tier | Privileged-field injection (`role`, `is_admin`, `balance`, ...) on own profile/me/settings endpoints, GET read-back REQUIRED (silent-ignore is not a finding), value restored afterwards (`restore_status` recorded). => `mass_assignment_readback`. |
| `logic_abuse` | INTRUSIVE tier | Coupon replay (same code twice, same identity) and checkout quantity tampering on explicitly supplied endpoints, read-back verified. => `logic_abuse_readback`. |

Every mode honors `--budget-s` (monotonic deadline, default 105 s < 120 s executor
kill; partial results + `deadline_partial` signal), `--stealth` (2.5 s pacing),
2 MB bounded reads, and the shared output contract.

## Secrets

Tokens/passwords never appear in tool output, reports, or logs — only
`token_fingerprint` (SHA-256 prefix). The only place secrets are stored is the
identity state file (`$BH_AUTH_STATE_DIR/<origin-hash>.json`, default
`/tmp/bh-auth-state`, written 0600 atomic). Operator credentials via env:
`BH_AUTH_TOKEN_A/B` (tokens win first), or `BH_AUTH_USER_A/B` +
`BH_AUTH_PASS_A/B` with optional `BH_AUTH_LOGIN_URL` / `BH_AUTH_REGISTER_URL`,
`BH_AUTH_EMAIL_DOMAIN` for the registration probe accounts.

## Degradation (not findings)

`auth_mode: "unavailable"` + machine-readable `reason`
(`write_not_allowed | captcha | verification_required | no_endpoint |
env_credentials_login_failed | ...`). A closed/verified registration flow is a
documented limitation, never a candidate finding — the oracle then stays
identity-gated rather than firing blind.

## Wiring

- adapter `auth_fuzz` (`harness/adapters/auth.py`, aliases `bola`, `mass_assign`,
  `logic_abuse`, `auth_bootstrap`) — runs on the harness interpreter, always available;
- planner layer `auth_fuzz` with a 6-entry escalating genealogy (bootstrap first,
  then GET-only oracle, then write modes; ScopeGuard gates INTRUSIVE tiers);
- coverage area `auth-logic-abuse` (priority 93, url targets) + pen-test-app seed at
  priority 94; layer added to `ALL_ASSESSMENT_LAYERS`;
- three new TIER_A deterministic verifiers in `harness/core/verifiers.py`:
  `bola_cross_identity_diff` (strict status/similarity evidence),
  `mass_assignment_readback`, `logic_abuse_readback` (both require
  `readback_confirmed`; evidence-poor candidates are rejected).

## Validation

- Unit + contract tests: `tests/test_tier2_auth.py` (deterministic fake clients, no
  live network) — oracle matrix (leak/secure/public/deadline), bootstrap orders
  (openapi, firebase, env, captcha), read-back gates, verifier accept/reject,
  token-leak checks, planner/coverage/verifier wiring.
- Full-chain integration against a synthetic vulnerable lab
  (`tests/lab_auth_app.py`, loopback stdlib server): expects exactly the seeded
  BOLA leaks (and NOT the public control), mass-assign `role` persistence with
  restore, and coupon replay — all from one bootstrap + three mode runs.
- Live read-only pass against a production SaaS target (see below) confirms the
  probe degrades gracefully (JSON 401/403 auth envelopes, Vercel edge JWT wall,
  absent OpenAPI) without sending a single state-changing request.

## Target notes (validated 2026-12-12, app.intothecryptoverse.com)

- Auth wall: unauthenticated `/api/*` => `401 {"error":"No authorization header…"}`;
  unsigned JWTs rejected at Vercel edge (`x-vercel-id`, middleware 403) — the BOLA
  oracle correctly refuses to run without two identities (`bola_skipped`).
- Identity: Firebase Auth (`cryptoverse-de522`); the bundle apiKey is API-restricted
  (rejected by identitytoolkit REST) and registration is not reachable generically,
  so bootstrap emits `auth_mode:"unavailable"` — correct behavior, not a bug. With
  operator `BH_AUTH_*` creds the full oracle runs unmodified.
- No OpenAPI at any standard path; surface discovered via JS mining (33 API paths
  across 60 chunks), which is exactly the discovery order the tool implements.
