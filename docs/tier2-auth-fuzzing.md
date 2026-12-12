# Tier-2 Authenticated Logic Abuse & BOLA (`harness/tools/tier2_auth.py`)

Built-in, zero-dependency Python probes (`httpx` only, no external binaries) implementing deterministic authenticated logic-abuse testing: two-identity session bootstrapping, GET-only BOLA/IDOR differential verification, mass assignment with read-back & restore, and coupon/checkout tampering.

---

## 1. Probe Modes (`auth_fuzz --mode …`)

| Mode | Risk Level | Behavior | Verifier Type |
|---|---|---|---|
| `bootstrap` | `INTRUSIVE` (`--allow-write`) | Identity broker. Acquisition order: operator env creds → OpenAPI schema discovery → JS-bundle route/API-key mining → register/login candidate vocabulary (JSON, form, Firebase identitytoolkit). Registers two identities (A owner, B cross-tenant) and persists them to a `0600` per-origin state file shared across one-shot tool invocations. | — (produces identity state) |
| `bola` | `LOW` (GET-only) | Two-identity differential oracle over discovered or supplied object URLs: `GET` as A (owner), as B (cross-tenant), and anonymous. Flags BOLA only when `A=200`, `B=200`, normalized body similarity `>= 0.92` (volatile JSON keys stripped), and anonymous is protected (`401`/`403`/`302`/`307`). Never fires `DELETE`/`PUT`/`POST`. | `bola_cross_identity_diff` (Tier A) |
| `mass_assign` | `INTRUSIVE` (`--allow-write`) | Injects privileged fields (`role`, `is_admin`, `balance`, etc.) on own profile/settings endpoints via `PATCH`/`PUT`. Requires `GET` read-back confirmation (silent-ignore is not a finding) and restores the original value afterwards (`restore_status` recorded). | `mass_assignment_readback` (Tier A) |
| `logic_abuse` | `INTRUSIVE` (`--allow-write`) | Tests coupon replay (same code applied twice) and checkout quantity/price tampering on explicitly discovered checkout/coupon endpoints, verified via state read-back. | `logic_abuse_readback` (Tier A) |

Every mode enforces a monotonic `--budget-s` deadline (default `105 s`, below the `120 s` executor timeout; emits partial results + `deadline_partial` signal), `--stealth` (`2.5 s` pacing), `2 MB` bounded streaming reads, and the shared structured JSON output contract.

---

## 2. Secrets Handling & Operator Credentials

Tokens and passwords never appear in tool stdout, logs, or reports — only a truncated SHA-256 `token_fingerprint`. Acquired credentials are stored atomically with `0600` permissions in `$BH_AUTH_STATE_DIR/<origin-hash>.json` (default `/tmp/bh-auth-state`).

Optional operator-supplied environment variables:
- `BH_AUTH_TOKEN_A`, `BH_AUTH_TOKEN_B` — pre-authenticated tokens (highest priority).
- `BH_AUTH_USER_A`, `BH_AUTH_PASS_A`, `BH_AUTH_USER_B`, `BH_AUTH_PASS_B` — login credentials.
- `BH_AUTH_LOGIN_URL`, `BH_AUTH_REGISTER_URL`, `BH_AUTH_EMAIL_DOMAIN` — optional endpoint and disposable-email overrides.

---

## 3. Graceful Degradation

When registration or login cannot be completed automatically, `bootstrap` emits `auth_mode: "unavailable"` with a machine-readable `reason` (`write_not_allowed`, `captcha`, `verification_required`, `no_endpoint`, `env_credentials_login_failed`). Closed or CAPTCHA-gated registration is recorded as a limitation — never a false-positive finding — and `bola` remains identity-gated rather than probing blind.

---

## 4. Harness Wiring & Verification

- **Adapter:** `AuthFuzzAdapter` (`harness/adapters/auth.py`, name `auth_fuzz`, aliases `auth_bootstrap`, `bola`, `mass_assign`, `logic_abuse`, `tier2_auth`), always available on the harness interpreter.
- **Coverage & Planner:** Mapped to coverage area `auth-logic-abuse` (priority 93, layer `auth_fuzz`) with a 6-step escalating `TECHNIQUE_TIERS` genealogy (bootstrap → GET-only BOLA → targeted BOLA → mass assignment → logic abuse → stealth) and `/pen-test-app` seed hypothesis. `ScopeGuard` and `ApprovalGate` gate all `INTRUSIVE` write modes.
- **Deterministic Verifiers (`harness/core/verifiers.py`):**
  - `bola_cross_identity_diff` — requires `owner_status == 200`, `attacker_status == 200`, `similarity >= 0.92`, and `unauth_status in (401, 403, 302, 307)`.
  - `mass_assignment_readback` & `logic_abuse_readback` — require non-empty `parameter` and `readback_confirmed == True`.
- **Automated Tests:** `tests/test_tier2_auth.py` validates unit contracts and runs a full-chain integration test against the loopback vulnerable lab (`tests/lab_auth_app.py`).
