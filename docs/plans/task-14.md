# TASK-14: Autorize-Style Dual-Account Differential Authorization Engine (`autorize_engine.py`)

- **Phase:** Phase 3 — High-ROI Authorized Verification Core
- **Branch:** `feat/task-14-autorize-engine`
- **Depends On:** `TASK-10` (Directed API Graph & Object-ID Harvester), `TASK-11` (Playwright SPA Crawler & Assisted Session Broker)
- **Downstream Consumers:** `TASK-15` (HTTP Repeater), `TASK-17` (Phase 3 Exit Gate), `TASK-22` (Attack Knowledge Graph), `TASK-27` (Independent PoC Verifier), `TASK-28` (Global RPS Enforcer), `TASK-31` (Deep Auth Protocols)
- **Goal:** Build a deterministic, zero-false-positive dual-account differential authorization verification engine modeled on PortSwigger Autorize and AuthMatrix. Replays captured Account-A traffic under Account B, anonymous, header/method-override, path-normalization, and schema-driven mass-assignment variants to prove BOLA/IDOR, BFLA, tier escalation, and missing-auth issues with triager-ready transcripts.

---

## 1. Why This Architecture Maximizes Bug-Bounty ROI

1. **Highest-Paying Class with Lowest Scanner Competition:** BOLA/IDOR (OWASP API1), BFLA (OWASP API5), and Broken Object Property Level Authorization / Mass Assignment (OWASP API3) consistently yield High–Critical payouts across HackerOne, Intigriti, YesWeHack, and CERT Polska because stateless scanners lack dual-account ownership context.
2. **Zero-False-Positive Bar ("No Reproducible Proof, No Report"):** Triage teams penalize noisy reports. Every `TIER_A` promotion requires:
   - Account-A baseline success (`2xx`) + Anonymous rejection (`401`/`403`/login redirect) where applicable, OR verified cross-account PII canary leakage, OR read-back state mutation confirmation.
   - Volatile field stripping before structural JSON diffing.
   - Complete redacted before/after HTTP transcripts + SHA-256 hashed artifacts for <5-minute triager reproduction.
3. **Budget & Program-Rule Efficiency:**
   - **Priority Scoring:** Endpoints are ranked by bounty value before replaying (object-ID-bearing paths, admin/tier/billing/role routes, JS-discovered unvisited routes from `TASK-12`, GraphQL operations) so request budgets hit the highest-value surfaces first.
   - **Program Safety Rails:** Strictly respects `ScopeGuard`, `Allowlist.max_rps` (and `BP-XXXX.md` rate limits), GET/HEAD/OPTIONS-only default, explicit `--allow-write` gating for write/mass-assignment checks, and auth-failure storm circuit-breaking.

---

## 2. Files to Create & Modify

| Action | File | Purpose |
| :--- | :--- | :--- |
| **Create** | `harness/tools/autorize_engine.py` | Core differential authorization engine, replay matrix generator, semantic-diff oracle, PII canary matcher, mass-assignment read-back verifier, storm detector, and CLI (`python -m harness.tools.autorize_engine`). |
| **Create** | `harness/adapters/autorize.py` | `AutorizeEngineAdapter(ToolAdapter)` wrapping `harness.tools.autorize_engine`, flag allowlist, stealth-mode args, and `StructuredToolResult` parsing. |
| **Modify** | `schemas/mission.sql` | Add `authz_matrix` table + indexes for persisting every `(endpoint_template, variant)` evaluation and evidence linkage. |
| **Modify** | `harness/core/memory.py` | Add `authz_matrix` CRUD methods (`upsert_authz_matrix_row`, `list_authz_matrix`, `summarize_authz_matrix`, `delete_authz_matrix`) and `get_captured_traffic_by_id`. |
| **Modify** | `harness/core/verifiers.py` | Add deterministic `TIER_A` verifiers for `autorize_bola_diff`, `autorize_bfla_diff`, `autorize_missing_auth`, and `autorize_mass_assignment_readback` (while keeping `tier2_auth.py` verifiers intact). |
| **Modify** | `harness/adapters/registry.py` | Register `AutorizeEngineAdapter` with aliases `("autorize_engine", "autorize", "authz_matrix", "authz_diff")`. |
| **Modify** | `harness/core/attack_catalog.py` | Add `autorize_engine` to `TOOL_SPECS` and wire into `auth_bola_idor` and `business_logic_tier` entries in `ATTACK_TYPES`. |
| **Modify** | `harness/tools/browser_crawler.py` | Support optional per-account PII canary metadata (`canary_markers`) stored in `sessions.json` when capturing Account A / Account B sessions. |
| **Modify** | `harness/core/planner.py` | Wire `autorize_engine` into the `auth_fuzz` / access-control planning ladder when `captured_traffic` + dual sessions are present. |
| **Create** | `tests/test_autorize_engine.py` | Unit tests against a local Flask/HTTP fixture with properly guarded + vulnerable endpoints (0 FPs) + optional live `crAPI` dual-account integration test. |
| **Modify** | `docs/plans/DEVELOPMENT_TASKS_BACKLOG.md` | Mark `TASK-14` `[x]` upon completion and passing verification. |

---

## 3. Database Schema & Persistence (`schemas/mission.sql` & `harness/core/memory.py`)

### 3.1 `authz_matrix` Table

Add to `schemas/mission.sql`:

```sql
-- Phase 3 (TASK-14): Autorize-style Dual-Account Differential Authorization Matrix
CREATE TABLE IF NOT EXISTS authz_matrix (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    endpoint_template TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT 'GET',
    graphql_op_name TEXT NOT NULL DEFAULT '',
    variant TEXT NOT NULL,
    baseline_account TEXT NOT NULL DEFAULT 'account_a',
    replay_account TEXT NOT NULL DEFAULT 'account_b',
    baseline_status INTEGER NOT NULL DEFAULT 0,
    replay_status INTEGER NOT NULL DEFAULT 0,
    anon_status INTEGER NOT NULL DEFAULT 0,
    verdict TEXT NOT NULL, -- ALLOW | DENY | PENDING | ERROR | SKIPPED
    vuln_class TEXT NOT NULL DEFAULT '', -- BOLA | BFLA | MA | MISSING_AUTH | ''
    confidence REAL NOT NULL DEFAULT 0.0,
    similarity_score REAL NOT NULL DEFAULT 0.0,
    canary_matched INTEGER NOT NULL DEFAULT 0,
    readback_confirmed INTEGER NOT NULL DEFAULT 0,
    diff_summary TEXT NOT NULL DEFAULT '',
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    transcript_artifact_path TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(mission_id, method, endpoint_template, graphql_op_name, variant),
    FOREIGN KEY (mission_id) REFERENCES missions(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_authz_matrix_mission_verdict
    ON authz_matrix(mission_id, verdict);
CREATE INDEX IF NOT EXISTS idx_authz_matrix_mission_class
    ON authz_matrix(mission_id, vuln_class);
```

### 3.2 `MissionStore` Methods (`harness/core/memory.py`)

- `get_captured_traffic_by_id(mission_id, traffic_id) -> dict | None`
- `upsert_authz_matrix_row(mission_id, *, endpoint_template, method, graphql_op_name, variant, baseline_account, replay_account, baseline_status, replay_status, anon_status, verdict, vuln_class, confidence, similarity_score, canary_matched, readback_confirmed, diff_summary, evidence_ids, transcript_artifact_path) -> int`
- `list_authz_matrix(mission_id, *, verdict=None, vuln_class=None, limit=500) -> list[dict]`
- `summarize_authz_matrix(mission_id) -> dict` (counts by `verdict`, `vuln_class`, and `pending_ids` ready for `TASK-15` Repeater queue).

---

## 4. Session Vault & Account Canary Design

Reuse the canonical `0600` Session Vault (`<mission_dir>/sessions.json`) created by `TASK-09` and `TASK-11`:

```json
{
  "accounts": {
    "account_a": {
      "origin": "http://127.0.0.1:18888",
      "headers": { "Authorization": "Bearer <token_a>" },
      "cookies": { "session": "<cookie_a>" },
      "csrf_tokens": { "X-CSRF-Token": "<csrf_a>" },
      "role": "owner_or_pro",
      "canary_markers": [
        "owner-a@example.com",
        "vehicle-uuid-from-a",
        "redloom-canary-a-9f2c"
      ]
    },
    "account_b": {
      "origin": "http://127.0.0.1:18888",
      "headers": { "Authorization": "Bearer <token_b>" },
      "cookies": { "session": "<cookie_b>" },
      "csrf_tokens": { "X-CSRF-Token": "<csrf_b>" },
      "role": "standard_or_lite",
      "canary_markers": [
        "user-b@example.com"
      ]
    }
  }
}
```

### Automatic Canary Resolution (No Manual Overhead)
Even if the operator did not manually seed a profile marker, `autorize_engine.py` automatically builds Account A's **exclusive canary set** by combining:
1. Explicit `canary_markers` from `sessions.json["accounts"]["account_a"]`.
2. Account A's email/username/sub claims decoded (without verification) from Account A's JWT payload if present.
3. Account-A-exclusive identifiers from `harvested_identifiers` (`account_label = 'account_a'`) that do **not** appear in `account_b` or `anonymous` traffic (e.g., `vehicle_id`, `order_id`, `email`, `vin`, `phone`, UUIDs, length >= 6, excluding generic booleans/short ints `0..99`).

---

## 5. Core Engine Architecture (`harness/tools/autorize_engine.py`)

### 5.1 Candidate Request Selection & Bounty-ROI Prioritization

1. Query `captured_traffic` (`account_label = 'account_a'`) joined with `api_endpoints` (`mission.db`), plus any `source = 'js_bundle'` routes from `TASK-12` that have concrete parameters or zero-param GET templates.
2. Deduplicate by `(method, path_template, graphql_op_name)` picking the highest-signal `2xx` baseline request per template (preferring JSON responses with non-empty bodies and non-static content types).
3. Filter out static assets (`.js`, `.css`, `.png`, `.svg`, `.woff2`, `/health`, `/metrics`, `/favicon.ico`) and out-of-scope URLs via `ScopeGuard`.
4. **Priority Ranking (highest ROI first):**
   - **P0 (Score 100):** Endpoints containing Account-A object IDs in path/query/body/GraphQL variables (`{uuid}`, `{int_id}`, `vehicle_id`, `order_id`, `user_id`, `account_id`, `org_id`, `tenant_id`).
   - **P1 (Score 85):** Privileged/tier/admin/management/billing/role routes (`/admin`, `/management`, `/internal`, `/billing`, `/subscription`, `/pro`, `/staff`, `/users/all`) and JS-discovered `client_gates` routes.
   - **P2 (Score 70):** Profile/account/settings write endpoints (`PUT`/`PATCH`/`POST` on `/me`, `/profile`, `/user`, `/account`, `/signup`, `/settings`) when `--allow-write` is enabled (mass assignment targets).
   - **P3 (Score 50):** All remaining authenticated `2xx` API endpoints.

### 5.2 The 6-Variant Replay Matrix

For each prioritized Account-A baseline request, execute applicable variants (respecting verb safety and `--allow-write`):

| Variant ID | Vuln Class | Method Safety | Description |
| :--- | :--- | :--- | :--- |
| `anon_replay` | `MISSING_AUTH` | Safe (`GET/HEAD/OPTIONS`; writes only with `--allow-write`) | Strip all auth headers (`Authorization`, `Cookie`, `X-API-Key`, `X-Auth-Token`, CSRF) and replay exact Account-A URL/body. Detects missing authentication on private/PII routes (excludes public/catalog routes). |
| `account_b_bola` | `BOLA` | Safe (`GET/HEAD/OPTIONS`; writes only with `--allow-write`) | Replay Account-A's request **keeping Account-A's object IDs** (in path, query, JSON body, or GraphQL variables) using **Account B's** credentials (`headers`, `cookies`, `csrf_tokens`). |
| `account_b_bfla` | `BFLA` | Safe (`GET/HEAD/OPTIONS`; writes only with `--allow-write`) | Replay Account-A's privileged/admin/tier-gated function (routes observed only for Account A or matching admin/management/tier patterns) using **Account B's** credentials. |
| `header_method_override` | `BFLA` / `MISSING_AUTH` | Safe by default (GET-based overrides; verb flips to POST/PUT/PATCH only with `--allow-write`) | Triggered when `account_b_*` or `anon_replay` returns `401`/`403`. Tests `X-Original-URL`, `X-Rewrite-URL`, `X-HTTP-Method-Override`, `X-Method-Override`, `X-Forwarded-For: 127.0.0.1`, and safe verb toggles (`HEAD`/`OPTIONS`/`GET`). |
| `path_normalization` | `BFLA` / `MISSING_AUTH` | Safe (`GET/HEAD/OPTIONS`) | Triggered when `account_b_*` or `anon_replay` returns `401`/`403`. Tests `/..;/`, trailing slash `/`, trailing dot `/.`, double-encoded `%252f` / `%2e%2e`, and case variation on the final static segment. |
| `mass_assignment` | `MA` | **Requires `--allow-write`** | Targets captured `POST`/`PUT`/`PATCH` JSON endpoints (or profile/signup endpoints from `api_endpoints`). Injects harvested schema fields from `TASK-10` + high-value privilege fields (`role`, `roles`, `tier`, `plan`, `is_admin`, `isAdmin`, `admin`, `tenant_id`, `org_id`, `subscription_status`, `credits`, `balance`, `verified`) one field (or small batch) at a time. **Always followed by an independent `GET` read-back** (and best-effort restoration of the original value) — a `200 OK` write response without read-back persistence is NEVER a finding. |

### 5.3 Semantic-Diff Oracle & Autorize Verdict Engine (Zero-FP Core)

Every replay response is compared against Account A's baseline (`R_a`), Anonymous (`R_anon`), and (when available) Account B's own-resource response (`R_b_self`):

1. **Volatile-Key Stripping & Normalization:**
   - Recursively remove volatile JSON keys: `timestamp`, `created_at`, `updated_at`, `modified_at`, `expires`, `expires_at`, `nonce`, `csrf`, `xsrf`, `trace_id`, `request_id`, `correlation_id`, `etag`, `last_login`, `iat`, `exp`, `jti`, `session_id`, `__v`.
   - Normalize dynamic ISO timestamps and request-scoped UUIDs in headers/bodies.
   - Extract:
     - `status_class` (`2xx`, `3xx`, `4xx`, `5xx`)
     - `json_skeleton` (sorted set of dotted key paths + value types, e.g., `data.user.email:str`)
     - `body_similarity` (`difflib.SequenceMatcher` ratio on canonicalized JSON, capped at 16 KB)
     - `canary_hits` (Account-A exclusive canary markers found in `R_replay` that do NOT appear in `R_b_self` or `R_anon`)
     - `soft_404_or_login_html` detection (HTML login shell, SPA `index.html`, or JSON `{"error": ...}` / `{"message": "unauthorized"}` / `{"data": null, "errors": [...]}` in GraphQL `200 OK` responses!).

2. **GraphQL `200 OK` Guard (Critical for Modern Bounty Targets):**
   - GraphQL servers frequently return HTTP `200` even on auth denial (`{"data": null, "errors": [{"message": "Forbidden"}]}`).
   - If `is_graphql` is true and `errors` is non-empty while `data` is `null` or empty → classify as **`DENY`**, never `ALLOW`.

3. **Autorize Verdict Classification (`ALLOW` / `DENY` / `PENDING`):**
   - **`DENY`:**
     - HTTP `401`, `403`, `404`, `405`, or `301`/`302`/`307` redirecting to a login/auth URL; OR
     - GraphQL `errors` with null `data`; OR
     - Soft-error JSON (`{"error": ...}`, `{"status": "forbidden"}`) or empty collection `[]` / `{}` when Account A returned non-empty records.
   - **`ALLOW` (Confirmed Vulnerability — Promotable to `TIER_A`):**
     - **BOLA (`account_b_bola`):** `R_a` is `2xx`, `R_anon` is `DENY`, `R_b` is `2xx` AND (`canary_hits` is non-empty **OR** (`skeleton_jaccard >= 0.85` AND `body_similarity >= 0.90` AND body is not identical to a public/static response AND body does not match `R_b_self`)).
     - **BFLA (`account_b_bfla`, `header_method_override`, `path_normalization`):** `R_a` is `2xx` on a privileged/admin/tier endpoint, `R_anon` is `DENY`, `R_b` is `2xx` with matching structural skeleton (`skeleton_jaccard >= 0.80`) and non-error payload (and for override/path mutations, direct `account_b_bfla` was `DENY`).
     - **MISSING_AUTH (`anon_replay`):** `R_a` is `2xx` containing Account-A PII/canary markers or private user-scoped data (endpoint `auth_requirement == 'authenticated'` or path matches private/account/admin/order/vehicle patterns), AND `R_anon` is `2xx` returning the same private canary/data (`canary_hits` non-empty or private schema match). Public endpoints (no canary, public config/products) are classified as `SKIPPED` (public), never `ALLOW`.
     - **MASS_ASSIGNMENT (`mass_assignment`):** Write returns `2xx` AND subsequent independent `GET` read-back confirms the injected privileged field persisted with the injected value (`readback_confirmed == True`), different from pre-write baseline.
   - **`PENDING` (Ambiguous — Queued for `TASK-15` Repeater / Human Review):**
     - `R_b` returns `2xx` with `0.50 <= body_similarity < 0.90` and no definitive canary hit; OR
     - `R_b` returns `500` where `R_a` returned `200` (potential server-side auth/object handling bug); OR
     - Write returns `2xx` with altered fields in the write response, but no `GET` read-back endpoint could be resolved automatically.
     - Persisted in `authz_matrix` with `verdict = 'PENDING'` and surfaced in `signals["pending_repeater_queue"]` for `TASK-15`.

---

## 6. Safety Rails, Rate Limiting & Auth-Storm Protection

1. **ScopeGuard Enforcement:** Every replay URL is validated through `ScopeGuard` / `is_url_in_scope` before any network I/O. Redirects are never followed automatically (`follow_redirects=False`); same-origin login redirects are inspected directly as `DENY` signals.
2. **Verb Safety:**
   - Default mode replays **only** `GET`, `HEAD`, `OPTIONS` (read-only).
   - `POST`, `PUT`, `PATCH`, `DELETE` replays and `mass_assignment` are **blocked** unless `--allow-write` is passed **and** the endpoint is not on a destructive denylist (`/delete`, `/remove`, `/destroy`, `/close-account`, `/cancel-subscription`, `/transfer`, `/purchase`, `/pay`, `/logout`).
   - Safe GraphQL `POST` queries (`graphql_op_type == 'query'`) are allowed in read-only mode; GraphQL `mutation` requires `--allow-write`.
3. **Rate Limiting (`BP-XXXX.md` & `Allowlist.max_rps`):**
   - Uses `TokenBucketRateLimiter` from `harness/policy/scope_guard.py`, initialized from `--max-rps` (defaulting to `Allowlist.max_rps` or `BP-XXXX.md` parsed RPS; interim until `TASK-28` global bucket).
   - Supports `--stealth` mode (caps to `1.0 req/s`, disables noisy path-normalization permutations).
   - Automatically backs off on `429 Too Many Requests` (respecting `Retry-After`) and aborts the wave if consecutive `429`/WAF blocks exceed threshold (`>= 5`).
4. **Auth-Failure Storm Detection:**
   - Track consecutive `401` / login-redirect responses when **re-verifying Account A's own baseline** or when Account B fails on a known-accessible Account-B health/profile route.
   - If `>= 3` consecutive auth-expiration failures occur:
     1. Immediately **pause/halt** further replays (prevents wasting RPS budget and polluting `authz_matrix` with false `DENY`s).
     2. Emit a structured `EventLogger.warning(EventCategory.TOOL, "SESSION_RECAPTURE_REQUIRED", ...)` event with `remediation_hint="Re-capture session via UI 'Login Once' button"` and set `signals["session_recapture_needed"] = True`, `signals["expired_account"] = <label>`.
     3. Return `error_kind = "AUTH_REQUIRED"` in `StructuredToolResult`.
5. **Secret Redaction:**
   - Raw `Authorization`, `Cookie`, and `X-CSRF-Token` values are read from `0600` `sessions.json` in memory only.
   - All persisted `captured_traffic` rows, `authz_matrix` rows, `EvidenceStore` transcript artifacts, and stdout JSON pass through `redact_headers` and `redact_body` from `harness/tools/mitm_capture_addon.py`.

---

## 7. Evidence, Transcripts & Downstream Integration

1. **Replay Transcript Artifacts (`EvidenceStore`):**
   - For every `ALLOW` finding (and optionally `PENDING`), write a standalone JSON + raw-HTTP markdown transcript into `<mission_dir>/artifacts/autorize_<vuln_class>_<id>.json` hashed in `SHA256SUMS`, containing:
     - Baseline Account-A request/response (redacted)
     - Replay Account-B / Anon / Mutated request/response (redacted)
     - Read-back request/response (for mass assignment)
     - Ready-to-run sanitized `curl` reproduction commands (using `$TOKEN_A` / `$TOKEN_B` placeholders)
     - Semantic diff summary, matched canary markers, and `captured_traffic` row IDs.
2. **Candidate Findings & `DeterministicVerifier` (`harness/core/verifiers.py`):**
   - Emit structured `candidate_findings` with `verifier_type` in:
     - `autorize_bola_diff` (CWE-639, default `HIGH`)
     - `autorize_bfla_diff` (CWE-285, default `HIGH`)
     - `autorize_missing_auth` (CWE-306, default `HIGH`)
     - `autorize_mass_assignment_readback` (CWE-915, default `HIGH`)
   - Register all four in `DeterministicVerifier.TIER_A_VERIFIERS` with strict objective checks (status codes, canary/similarity or `readback_confirmed`, non-empty transcript artifact path).
3. **Graph & Verifier Queue Readiness (`TASK-22` / `TASK-27`):**
   - Each `CandidateFinding` includes `finding_class` (`BOLA|BFLA|MA|MISSING_AUTH`), `endpoint_template`, `evidence_ids`, `transcript_artifact_path`, and `confidence` (`0.0–1.0`) so `TASK-22` (Attack Knowledge Graph) and `TASK-27` (`poc_verifier.py`) can ingest them without schema changes.

---

## 8. CLI & Adapter Contract

### CLI (`python -m harness.tools.autorize_engine`)
```bash
python -m harness.tools.autorize_engine run <target_url> \
  --mission-id <id> \
  --mission-dir <dir> \
  --baseline-account account_a \
  --replay-account account_b \
  --max-rps 5.0 \
  --max-endpoints 50 \
  [--variants bola,bfla,anon,overrides,path_norm,mass_assign] \
  [--allow-write] \
  [--stealth] \
  [--timeout-s 120]
```

### Adapter (`harness/adapters/autorize.py`)
- `name = "autorize_engine"`
- `aliases = ("autorize", "authz_matrix", "authz_diff")`
- `layer = "auth_fuzz"`
- `default_risk = RiskLevel.LOW` (elevates to `RiskLevel.INTRUSIVE` when `--allow-write` is present)
- `parse_output()` extracts `candidate_findings`, `signals` (`matrix_summary`, `pending_repeater_queue`, `session_recapture_needed`), and `artifact_path`.

---

## 9. Verification & Acceptance Criteria

### 9.1 Unit Tests (`tests/test_autorize_engine.py`)
Spin up a local loopback HTTP/Flask test fixture containing **both properly guarded and intentionally vulnerable** endpoints:
1. **Guarded BOLA control** (`GET /api/secure/orders/{id}`: 200 for A, 403 for B, 401 for anon) → `DENY`, **0 findings**.
2. **Vulnerable BOLA** (`GET /api/orders/{id}`: 200 for A with A-canary, 200 for B returning A's order, 401 for anon) → `ALLOW`, `BOLA` (`TIER_A`).
3. **Public endpoint control** (`GET /api/public/catalog`: 200 identical for A, B, anon) → `SKIPPED` (public), **0 findings**.
4. **Vulnerable BFLA** (`GET /api/admin/users`: 200 for A, 200 for B, 401 for anon) → `ALLOW`, `BFLA` (`TIER_A`).
5. **Guarded BFLA + Header Override bypass** (`GET /api/internal/report`: 403 for B normally, 200 with `X-Original-URL`) → `ALLOW`, `BFLA` (`TIER_A`).
6. **Vulnerable Missing Auth** (`GET /api/private/profile/{id}`: 200 for A with PII canary, 200 for anon returning A's PII) → `ALLOW`, `MISSING_AUTH` (`TIER_A`).
7. **Mass Assignment (silent-ignore control vs. persisted vulnerability):**
   - Silent-ignore (`PATCH /api/me/safe` returns 200, GET read-back unchanged) → `DENY`, **0 findings**.
   - Vulnerable (`PATCH /api/me` accepts `{"role": "admin"}`, GET read-back shows `"role": "admin"`) → `ALLOW`, `MA` (`TIER_A`, only when `--allow-write` is set; skipped when read-only).
8. **GraphQL `200 OK` Auth Error control** (`POST /graphql` returning `200` with `{"data": null, "errors": [{"message": "Unauthorized"}]}`) → `DENY`, **0 findings**.
9. **Auth-Failure Storm Circuit Breaker:** Inject 3 consecutive `401`s on Account A baseline → engine pauses immediately, emits `SESSION_RECAPTURE_REQUIRED`, returns `AUTH_REQUIRED`.
10. **Persistence & Redaction:** Verify `authz_matrix` rows in SQLite, `SHA256SUMS` artifact integrity, and zero raw tokens/cookies in DB rows, artifacts, or stdout.

### 9.2 Live Loopback Integration Verification (`crAPI`)
- Run against local `crAPI` (`http://127.0.0.1:18888`) with two captured accounts (`account_a` = admin/owner, `account_b` = subscriber):
  - Detects **≥ 1 real BOLA** (e.g., `/workshop/api/mechanic/service_requests` or `/identity/api/v2/vehicle/{vehicle_id}/location`) and **≥ 1 real BFLA** (e.g., `/identity/management/users/all` or `/community/api/v2/community/posts/...`) with complete redacted transcripts and **0 false positives**.

### 9.3 Definition of Done
- `.venv/bin/pytest tests/test_autorize_engine.py` passes 100%.
- Full test suite `.venv/bin/pytest` passes with zero regressions.
- `TASK-14` checked `[x]` in `docs/plans/DEVELOPMENT_TASKS_BACKLOG.md`.
- Clean commit on `feat/task-14-autorize-engine` authored by `Michal Konik <64347630+michalkonik@users.noreply.github.com>` with no AI attribution.
