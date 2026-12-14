# Managed `mitmproxy` Traffic Capture & Session Vault

RedLoom uses a per-mission managed `mitmdump` capture proxy (`harness/tools/proxy_capture.py` + `harness/tools/mitm_capture_addon.py`) to record every in-scope HTTP, HTTPS, GraphQL, and WebSocket exchange into `mission.db` while keeping sensitive credentials isolated in a `0600` Session Vault.

---

## Architecture

```
Browser / Crawler / HTTP Client
        │  (HTTP_PROXY=http://127.0.0.1:<ephemeral_port>)
        ▼
mitmdump (127.0.0.1:<port>) ──► mitm_capture_addon.py (stdlib + mitmproxy)
                                      │
                    ┌─────────────────┴─────────────────┐
                    ▼                                   ▼
       ScopeGuard Policy Check             Out-of-Scope Dropped
       (hosts, urls, cidrs,                (analytics, CDNs,
        excluded_hosts/paths,               third-party domains)
        protected_domains)
                    │
        ┌───────────┴───────────┐
        ▼                       ▼
mission.db (WAL SQLite)   <mission_dir>/sessions.json (0600)
- captured_traffic        - accounts.<label>.headers
  (redacted headers/body) - accounts.<label>.cookies
- session_vault_refs      - accounts.<label>.csrf_tokens
  (metadata only)
```

### Cross-Venv Design
`mitmdump` typically runs in its own isolated virtualenv (`~/.tools/venvs/mitmproxy`, e.g. Python 3.14) separate from the harness `.venv` (Python 3.12). Therefore, `harness/tools/mitm_capture_addon.py` has **zero external dependencies** outside the Python standard library and `mitmproxy`, receiving its mission configuration via a `0600` JSON policy file (`BH_PROXY_CONFIG`).

---

## Security & Secret Handling

- **Strict Loopback Binding:** `ProxyCaptureDaemon` refuses any non-loopback listen address (`0.0.0.0` raises `ValueError`). Ports are ephemeral by default (`port=0`).
- **ScopeGuard Filtering:** Out-of-scope requests are forwarded transparently to the client but **never written** to SQLite or the Session Vault.
- **Secret Redaction:** `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `X-CSRF-Token`, `X-XSRF-Token`, JWT strings, and sensitive JSON fields (`password`, `access_token`, `refresh_token`, `secret`) are replaced with `[REDACTED]` before writing to `captured_traffic` or logs.
- **`0600` Session Vault (`<mission_dir>/sessions.json`):** Live tokens, cookies, and CSRF tokens are merged atomically with `0600` permissions using the canonical multi-account format consumed by `SchemathesisAdapter` and `JwtToolAdapter`:

```json
{
  "accounts": {
    "account_a": {
      "origin": "http://127.0.0.1:18888",
      "headers": { "Authorization": "Bearer <token>" },
      "cookies": { "sid": "<cookie>" },
      "csrf_tokens": { "X-CSRF-Token": "<csrf>" },
      "updated_at": "2026-12-13T22:00:00+00:00"
    }
  }
}
```

---

## Usage

### Python API (Context Manager with Guaranteed Cleanup)

```python
from harness.models import Allowlist
from harness.tools.proxy_capture import ProxyCaptureDaemon

allowlist = Allowlist(mission_id="m-01", hosts=["127.0.0.1"], urls=["http://127.0.0.1:18888"])

with ProxyCaptureDaemon(
    mission_id="m-01",
    mission_dir="/tmp/missions/m-01",
    allowlist=allowlist,
    default_account_label="account_a",
) as proxy:
    print(proxy.proxy_url)            # http://127.0.0.1:<ephemeral_port>
    proxy.set_account_label("account_b")  # switch active tag live without restarting
    print(proxy.status())
```

### CLI

```bash
python -m harness.tools.proxy_capture start --mission-id m-01 --mission-dir /tmp/m-01 --allow-host 127.0.0.1 --account-label account_a
python -m harness.tools.proxy_capture status --mission-id m-01 --mission-dir /tmp/m-01
python -m harness.tools.proxy_capture set-account --mission-id m-01 --mission-dir /tmp/m-01 --account-label account_b
python -m harness.tools.proxy_capture stop --mission-id m-01 --mission-dir /tmp/m-01
```

---

## Directed API Graph & Object-ID Harvester (`TASK-10`)

`harness/core/api_graph.py` transforms raw `captured_traffic` rows in `mission.db` into a structured, queryable API model and a synthetic OpenAPI 3.0.3 specification:

- **Path Normalization (`api_endpoints`):** Converts dynamic segments into OpenAPI-safe templates (`/api/v2/orders/48291` → `/api/v2/orders/{int_id}`, `/users/550e8400-...` → `/users/{uuid}`, `/orgs/10/orders/48291` → `/orgs/{int_id}/orders/{int_id_2}`, MongoDB ObjectIds → `{hex_id}`, ULIDs → `{ulid}`, prefixed SaaS IDs → `{prefixed_id}`).
- **Schema Merging & GraphQL Support:** Merges observed query parameters, JSON/form request schemas, JSON response schemas, response status codes, GraphQL operation names/types/variables schemas, and authentication requirements (`authenticated` vs `anonymous`) with detected schemes (`bearer`, `cookie`, `api_key`).
- **Owner-Tagged Object-ID Harvester (`harvested_identifiers`):** Extracts concrete resource identifiers (`order_id`, `user_id`, `account_id`, `room_id`, `org_id`, UUIDs, numeric IDs) from paths, query strings, request bodies, GraphQL variables, and response bodies (with truncated-JSON fallback), tagged by owning `account_label` and `source_endpoint`. Sensitive keys and `[REDACTED]` values are never harvested.
- **Synthetic OpenAPI 3.0.3 Export:** Writes `<mission_dir>/captured_openapi.json` atomically (excluding static assets by default) so `SchemathesisAdapter` and secondary harnesses can immediately test discovered endpoints even when the target publishes no Swagger/OpenAPI spec.

### Python API

```python
from harness.core.api_graph import DirectedApiGraph
from harness.core.memory import MissionStore

store = MissionStore("/tmp/missions/m-01")
graph = DirectedApiGraph(store, "m-01")

stats = graph.ingest_from_store()
openapi_path = graph.export_openapi()  # /tmp/missions/m-01/captured_openapi.json
ids_by_account = graph.get_object_ids_by_account()
```

### CLI

```bash
python -m harness.core.api_graph build --mission-id m-01 --mission-dir /tmp/m-01
python -m harness.core.api_graph summary --mission-id m-01 --mission-dir /tmp/m-01
python -m harness.core.api_graph export-openapi --mission-id m-01 --mission-dir /tmp/m-01
```

---

## Playwright Stateful SPA Crawler & "Login Once" Assisted Session Broker (`TASK-11`)

`harness/tools/browser_crawler.py`, `harness/tools/_playwright_worker.py`, and `harness/adapters/browser.py` drive modern React/Next.js/Vue/Angular SPAs through `ProxyCaptureDaemon` (`mitmproxy`) and provide a clean operator-assisted dual-account login flow.

### Capabilities

- **Autonomous Headless SPA Crawler (`BrowserCrawler` / `BrowserCrawlerAdapter`):**
  - Auto-resolves a Playwright-capable Python interpreter (`BH_PLAYWRIGHT_PYTHON`, current venv, `~/.tools/venvs/playwright`, or `~/.tools/venvs/theharvester`) and Chromium/Chrome executable (`BH_CHROME_BIN`, Playwright cache, or `/usr/bin/google-chrome`).
  - Routes all browser traffic through `ProxyCaptureDaemon` (`ignore_https_errors=True` for MITM capture) and enforces `ScopeGuard` on navigations and out-of-scope write calls.
  - Inspects accessibility-tree snapshots, clicks safe navigation tabs/menus/modals, submits safe read-only search/filter forms, records all loaded `<script>` URLs (for `TASK-12` `js_reverse.py`) and triggered XHR/Fetch/GraphQL requests, and refreshes `DirectedApiGraph` + `captured_openapi.json`.
  - **Destructive-Action Guardrails:** Automatically skips buttons/links matching destructive patterns (`delete`, `remove`, `close account`, `purchase`, `transfer`, `withdraw`, `logout`, `sign out`, `revoke`, `purge`, etc.) and enforces page/click budgets and rate limits.
- **Operator-Assisted Login ("Login Once") Session Broker (`AssistedSessionBroker`):**
  - Exposed in the RedLoom Web UI (**Login Once** / **Capture Session** with live **Account A** and **Account B** status badges + expiry timestamps) and over FastAPI:
    - `POST /api/sessions/assisted-login/start` — launches a headed Chromium window (auto-detecting X11/Wayland `DISPLAY` / `WAYLAND_DISPLAY`) routed through `mitmproxy` so the operator can sign in manually (respecting CAPTCHAs, 2FA, and SSO).
    - `POST /api/sessions/assisted-login/capture` — exports Playwright `storage_state` (cookies + `localStorage` + `sessionStorage`) plus observed `Authorization` / CSRF headers into the `0600` Session Vault (`<mission_dir>/sessions.json`) tagged `account_a` or `account_b`, with computed expiry timestamp persisted in `session_vault_refs`.
    - `POST /api/sessions/assisted-login/cancel` — cleanly closes an active login window without saving.
    - `GET /api/sessions/assisted-login/list` (alias `GET /api/sessions/list`) — returns non-secret session status metadata (never raw tokens/cookies).
- **Optional AI-Driven Browser Mode (`local-browser-agent`):**
  - Deterministic Playwright crawling is the fast, zero-LLM-cost default (`--mode crawl`).
  - When `michalkonik/local-browser-agent` is installed on the host, `BrowserCrawlerAdapter` also supports `--mode ai_agent --prompt "..."` for goal-directed multi-step visual UI workflows.

### CLI

```bash
python -m harness.tools.browser_crawler crawl https://app.example.com \
  --mission-id m-01 --mission-dir /tmp/m-01 --account account_a --max-pages 15
```

---

## JS Bundle & SourceMap Reverse Engineer (`TASK-12`)

`harness/tools/js_reverse.py` and `harness/adapters/js_reverse.py` (`JsReverseAdapter`, registered in `AdapterRegistry` under `js_reverse`, `sourcemap_reverse`, `js_re`) download and statically analyze frontend JavaScript chunks and `.js.map` sourcemaps discovered during SPA crawling.

### Capabilities

- **Bundle & Chunk Discovery (`ScopeGuard` + Size Caps):**
  - Seeds from `<mission_dir>/browser_crawl_*.json` (`script_urls`), `captured_traffic` JS rows, target HTML `<script>` / `<link rel="modulepreload">` tags, and explicit `--script-url` arguments.
  - Probes common Vite (`/.vite/manifest.json`, `/manifest.json`) and Create React App / Webpack (`/asset-manifest.json`) manifests, and recursively follows dynamic `import(...)` and Webpack runtime chunk maps up to bounded depth/count (`max_bundles=80`, `max_bundle_bytes=5 MiB`, `max_sourcemap_bytes=15 MiB`, `max_total_bytes=60 MiB`).
  - Every request (including HTTP redirects) is checked against `ScopeGuard`; out-of-scope third-party CDNs and oversized files are skipped and logged in the report.
- **SourceMap Probing & Safe Unpacking (`<mission_dir>/src/frontend/`):**
  - Locates `.js.map` via `SourceMap` / `X-SourceMap` headers, `//# sourceMappingURL=` directives (including inline `data:application/json;base64,...` URIs), and optional `.map` suffix probing.
  - Unpacks `sources` / `sourcesContent` into `<mission_dir>/src/frontend/` with strict path-traversal containment (`resolved.is_relative_to(frontend_root)`), skipping `node_modules` by default so white-box analyzers (`Semgrep`, `Vulnhuntr`, `Shannon`) can inspect first-party frontend source directly.
- **Structured Static Extractors:**
  - **Hidden / Unvisited API Routes & GraphQL Operations:** REST endpoints (`/api/...`, `/v1/...`, `/admin/...`, `/internal/...`, etc.) with HTTP method inference and `${param}` / `:param` template normalization, plus GraphQL `query`/`mutation`/`subscription` names.
  - **Client-Side Tier / Role / Feature Gates:** expressions such as `user.tier === "pro"`, `role === "admin"`, `isPro`, `hasPermission(...)`, and `featureFlags.*`.
  - **Exposed Configs & Candidate Secrets:** Firebase/Supabase URLs, S3/GCS/Azure Blob buckets, OAuth client IDs, staging/internal hostnames, and known/high-entropy keys (masked with `prefix...suffix` + SHA-256 fingerprint so raw secrets are never written to logs).
  - **Client-Side DOM Sink Inventory:** `dangerouslySetInnerHTML`, `innerHTML`/`outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, and `postMessage` listeners missing origin validation.
- **`DirectedApiGraph` Merge (`source="js_bundle"`):**
  - Registers discovered routes and GraphQL operations into `api_endpoints` tagged `source="js_bundle"` (preserving `source="proxy_capture"` for routes already observed live) and refreshes `<mission_dir>/captured_openapi.json`.

### CLI

```bash
python -m harness.tools.js_reverse analyze https://app.example.com \
  --mission-id m-01 --mission-dir /tmp/m-01 --account account_a
```

