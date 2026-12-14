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
