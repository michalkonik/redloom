"""Tests for TASK-12: JS Bundle & SourceMap Reverse Engineer (`js_reverse.py`)."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import httpx
import pytest

from harness.adapters.js_reverse import JsReverseAdapter
from harness.adapters.registry import AdapterRegistry
from harness.core.api_graph import DirectedApiGraph
from harness.core.memory import MissionStore
from harness.models import Allowlist
from harness.tools.js_reverse import (
    JsBundleReverseEngineer,
    JsReverseConfig,
    decode_inline_sourcemap,
    discover_chunks_from_js,
    discover_scripts_from_html,
    extract_api_routes,
    extract_client_gates,
    extract_dom_sinks,
    extract_exposed_configs,
    parse_manifest_json,
    unpack_sourcemap,
)


# ---------------------------------------------------------------------------
# Fixtures: Synthetic Webpack & Vite Apps served via httpx.MockTransport
# ---------------------------------------------------------------------------


WEBPACK_HTML = """<!doctype html>
<html>
<head>
  <script src="/static/js/main.js"></script>
  <script src="https://cdn.thirdparty-analytics.example/tracker.js"></script>
</head>
<body><div id="root"></div></body>
</html>
"""

WEBPACK_ASSET_MANIFEST = {
    "files": {
        "main.js": "/static/js/main.js",
        "billing.chunk.js": "/static/js/billing.9f8e7d.chunk.js",
    },
    "entrypoints": ["/static/js/main.js"],
}

WEBPACK_MAIN_JS = """
__webpack_require__.p = "/static/js/";
var chunkUrl = function(e) { return ({admin:"a1b2c3d4"}[e]||e) + ".chunk.js"; };
async function loadProfile(userId) {
  const res = await fetch(`/api/v2/users/${userId}/profile`, { method: "GET" });
  return res.json();
}
function checkAccess(user) {
  if (user.tier === "pro" && isPro) {
    return true;
  }
  return hasPermission("billing:refund");
}
const firebaseConfig = {
  databaseURL: "https://acme-prod-1234.firebaseio.com",
  authDomain: "acme-prod-1234.firebaseapp.com",
  storageBucket: "acme-prod-1234.appspot.com",
  apiKey: "AIzaSyD4x9Qm2Lp8Vz1Kr7Nt6Bw3Cy5Hj0Xf9Ue"
};
const oauthClient = { clientId: "123456789012-abcdef1234567890abcdef12345678.apps.googleusercontent.com" };
//# sourceMappingURL=main.js.map
"""

WEBPACK_ADMIN_CHUNK_JS = """
async function deleteUser(uid) {
  return axios.delete(`/api/v2/admin/users/${uid}`);
}
async function refundOrder(orderId) {
  return fetch(`/internal/billing/orders/${orderId}/refund`, { method: "POST" });
}
const GQL_UPGRADE = `
  mutation UpgradeAccountTier($userId: ID!, $tier: String!) {
    upgradeTier(userId: $userId, tier: $tier) { id tier }
  }
`;
const GQL_TENANTS = `query GetAllTenants { tenants { id name } }`;
const supaUrl = "https://xyzcompanyprod.supabase.co";
const bucketUrl = "https://acme-backups-private.s3.amazonaws.com/exports";
const stagingApi = "https://staging.api.acme.local/v1/health";
const webhookSecret = "whsec_9K4mP2xL8qR7vN1bT5wY3zC6fH0jD8sA";
if (user.role === "admin" || featureFlags.beta_admin_panel) {
  console.log("admin");
}
window.addEventListener("message", function(evt) {
  document.getElementById("out").innerHTML = evt.data.html;
});
window.addEventListener("message", function(evt) {
  if (evt.origin !== "https://app.acme.test") return;
  console.log(evt.data);
});
function renderUnsafe(html) {
  return { dangerouslySetInnerHTML: { __html: html } };
}
"""

WEBPACK_BILLING_CHUNK_JS = """
export function runCalc(expr) {
  return eval(expr);
}
export function listInvoices() {
  return api.get("/api/v2/billing/invoices");
}
"""

WEBPACK_MAIN_SOURCEMAP = {
    "version": 3,
    "file": "main.js",
    "sources": [
        "webpack://acme-web/./src/pages/Dashboard.tsx",
        "webpack://acme-web/./src/api/client.ts",
        "webpack://acme-web/./node_modules/react/index.js",
        "webpack://acme-web/../../../../etc/passwd",
    ],
    "sourcesContent": [
        'export function Dashboard({ user }: any) { if (user.role === "superadmin") return "/api/v3/superadmin/audit"; return null; }\n',
        'export const API_ROOT = "/api/v2/graphql";\n',
        "module.exports = {};\n",
        "root:x:0:0:root:/root:/bin/bash\n",
    ],
    "mappings": "",
}


# ---------------------------------------------------------------------------
# 1. Pure Unit Tests for Static Extractors & SourceMap Unpacking
# ---------------------------------------------------------------------------


def test_extract_api_routes_and_graphql_ops():
    js = """
    axios.post("/api/v2/orders/:orderId/cancel");
    fetch(`/internal/admin/impersonate/${targetId}`, { method: "PUT" });
    const q = `query ListSecrets { secrets { id } }`;
    const m = `mutation RotateKey($id: ID!) { rotateKey(id: $id) { ok } }`;
    const noise = "/static/logo.png";
    const mime = "/json";
    """
    routes, gql_ops = extract_api_routes(js, source_name="app.js")
    route_pairs = {(r["method"], r["path"]) for r in routes}
    assert ("POST", "/api/v2/orders/{orderId}/cancel") in route_pairs
    assert ("PUT", "/internal/admin/impersonate/{targetId}") in route_pairs
    assert all(not r["path"].endswith(".png") for r in routes)
    assert all(r["path"] != "/json" for r in routes)

    gql_pairs = {(g["operation_type"], g["operation_name"]) for g in gql_ops}
    assert ("query", "ListSecrets") in gql_pairs
    assert ("mutation", "RotateKey") in gql_pairs


def test_extract_client_gates_configs_and_dom_sinks():
    gates = extract_client_gates(WEBPACK_MAIN_JS + "\n" + WEBPACK_ADMIN_CHUNK_JS, "bundle.js")
    gate_exprs = {g["expression"] for g in gates}
    assert any("tier" in e and "pro" in e for e in gate_exprs)
    assert any("role" in e and "admin" in e for e in gate_exprs)
    assert "isPro" in gate_exprs
    assert 'hasPermission("billing:refund")' in gate_exprs
    assert any("beta_admin_panel" in e for e in gate_exprs)

    configs = extract_exposed_configs(WEBPACK_MAIN_JS + "\n" + WEBPACK_ADMIN_CHUNK_JS, "bundle.js")
    kinds = {c["kind"] for c in configs}
    assert "firebase_database_url" in kinds
    assert "supabase_url" in kinds
    assert "s3_bucket" in kinds
    assert "oauth_client_id" in kinds
    assert "internal_or_staging_host" in kinds
    assert "google_api_key" in kinds
    assert "high_entropy_key" in kinds

    # Sensitive values MUST be masked (no raw secret leaked)
    for c in configs:
        if c["sensitive"]:
            assert "AIzaSyD4x9Qm2Lp8Vz1Kr7Nt6Bw3Cy5Hj0Xf9Ue" not in c["value"]
            assert "whsec_9K4mP2xL8qR7vN1bT5wY3zC6fH0jD8sA" not in c["value"]
            assert "sha256:" in c["value"]

    sinks = extract_dom_sinks(WEBPACK_ADMIN_CHUNK_JS + "\n" + WEBPACK_BILLING_CHUNK_JS, "bundle.js")
    sink_types = {s["sink_type"] for s in sinks}
    assert "dangerouslySetInnerHTML" in sink_types
    assert "innerHTML" in sink_types
    assert "eval" in sink_types
    assert "postMessage_no_origin_check" in sink_types
    assert "postMessage_listener" in sink_types


def test_unpack_sourcemap_prevents_path_traversal_and_skips_node_modules(tmp_path: Path):
    out_dir = tmp_path / "src" / "frontend"
    res = unpack_sourcemap(WEBPACK_MAIN_SOURCEMAP, out_dir, skip_node_modules=True)
    assert res["valid"] is True
    assert res["skipped_node_modules"] == 1
    assert "src/pages/Dashboard.tsx" in res["unpacked_files"]
    assert "src/api/client.ts" in res["unpacked_files"]
    assert not any("node_modules" in f for f in res["unpacked_files"])
    # Path traversal entry must stay strictly inside out_dir (never touch /etc/passwd or parent)
    for rel in res["unpacked_files"]:
        resolved = (out_dir / rel).resolve()
        assert resolved.is_relative_to(out_dir.resolve())


# ---------------------------------------------------------------------------
# 2. End-to-End Webpack Fixture + DirectedApiGraph Merge + ScopeGuard
# ---------------------------------------------------------------------------


def test_webpack_end_to_end_analysis_and_api_graph_merge(tmp_path: Path):
    mission_dir = tmp_path / "mission_webpack"
    mission_id = "m-webpack-01"
    requested_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested_urls.append(url)
        if url == "https://app.acme.test/":
            return httpx.Response(200, text=WEBPACK_HTML, headers={"content-type": "text/html"})
        if url == "https://app.acme.test/asset-manifest.json":
            return httpx.Response(200, json=WEBPACK_ASSET_MANIFEST)
        if url == "https://app.acme.test/static/js/main.js":
            return httpx.Response(200, text=WEBPACK_MAIN_JS, headers={"content-type": "application/javascript"})
        if url == "https://app.acme.test/static/js/main.js.map":
            return httpx.Response(200, json=WEBPACK_MAIN_SOURCEMAP)
        if url == "https://app.acme.test/static/js/admin.a1b2c3d4.chunk.js":
            return httpx.Response(200, text=WEBPACK_ADMIN_CHUNK_JS, headers={"content-type": "application/javascript"})
        if url == "https://app.acme.test/static/js/billing.9f8e7d.chunk.js":
            return httpx.Response(200, text=WEBPACK_BILLING_CHUNK_JS, headers={"content-type": "application/javascript"})
        return httpx.Response(404, text="not found")

    # Pre-seed a live proxy_capture endpoint to verify its provenance is preserved
    store = MissionStore(mission_dir)
    store.create_mission(
        mission_id=mission_id,
        prompt="test webpack js reverse",
        target="https://app.acme.test/",
        autonomy_mode="interactive",
    )
    store.add_captured_traffic(
        mission_id,
        account_label="account_a",
        method="GET",
        url="https://app.acme.test/api/v2/billing/invoices",
        normalized_path="/api/v2/billing/invoices",
        response_status=200,
        content_type="application/json",
        response_body_excerpt='{"invoices": []}',
    )
    graph = DirectedApiGraph(store, mission_id)
    graph.ingest_from_store()

    allowlist = Allowlist(mission_id=mission_id, hosts=["app.acme.test"], urls=["https://app.acme.test/"])
    cfg = JsReverseConfig(rate_limit_ms=0)
    engine = JsBundleReverseEngineer(
        mission_id=mission_id,
        mission_dir=mission_dir,
        allowlist=allowlist,
        config=cfg,
        transport=httpx.MockTransport(handler),
    )

    report = engine.analyze(target_url="https://app.acme.test/")

    # Out-of-scope third-party script was blocked by ScopeGuard and NEVER fetched
    assert all("thirdparty-analytics.example" not in u for u in requested_urls)
    assert any("thirdparty-analytics.example" in s["url"] for s in report["skipped_out_of_scope"])

    # Main bundle + webpack runtime admin chunk + asset-manifest billing chunk all analyzed
    analyzed_urls = {b["url"] for b in report["bundles_analyzed"]}
    assert "https://app.acme.test/static/js/main.js" in analyzed_urls
    assert "https://app.acme.test/static/js/admin.a1b2c3d4.chunk.js" in analyzed_urls
    assert "https://app.acme.test/static/js/billing.9f8e7d.chunk.js" in analyzed_urls

    # SourceMap unpacked into <mission_dir>/src/frontend/
    frontend_dir = mission_dir / "src" / "frontend"
    assert (frontend_dir / "src" / "pages" / "Dashboard.tsx").exists()
    assert (frontend_dir / "src" / "api" / "client.ts").exists()
    assert report["stats"]["sourcemaps_unpacked"] == 1

    # Routes extracted from bundles AND unpacked sources
    route_paths = {r["path"] for r in report["api_routes"]}
    assert "/api/v2/users/{userId}/profile" in route_paths
    assert "/api/v2/admin/users/{uid}" in route_paths
    assert "/internal/billing/orders/{orderId}/refund" in route_paths
    assert "/api/v3/superadmin/audit" in route_paths  # came from unpacked Dashboard.tsx!

    # GraphQL operations extracted
    gql_names = {g["operation_name"] for g in report["graphql_operations"]}
    assert "UpgradeAccountTier" in gql_names
    assert "GetAllTenants" in gql_names

    # DirectedApiGraph contains JS routes tagged source="js_bundle" while preserving proxy_capture
    js_endpoints = graph.list_endpoints(source="js_bundle")
    js_templates = {(e["method"], e["path_template"]) for e in js_endpoints}
    assert ("DELETE", "/api/v2/admin/users/{uid}") in js_templates
    assert ("POST", "/internal/billing/orders/{orderId}/refund") in js_templates
    assert ("GET", "/api/v3/superadmin/audit") in js_templates

    proxy_endpoints = graph.list_endpoints(source="proxy_capture")
    assert any(e["path_template"] == "/api/v2/billing/invoices" for e in proxy_endpoints)

    # OpenAPI export exists and includes declared path parameters for JS-discovered templated routes
    openapi_path = Path(report["api_graph"]["openapi_path"])
    assert openapi_path.exists()
    spec = json.loads(openapi_path.read_text(encoding="utf-8"))
    assert "/api/v2/admin/users/{uid}" in spec["paths"]
    delete_op = spec["paths"]["/api/v2/admin/users/{uid}"]["delete"]
    param_names = {p["name"] for p in delete_op.get("parameters", [])}
    assert "uid" in param_names


# ---------------------------------------------------------------------------
# 3. Vite Fixture with Inline Base64 SourceMap + Crawl Artifact Seed Loading
# ---------------------------------------------------------------------------


def test_vite_manifest_inline_sourcemap_and_crawl_artifact_seeds(tmp_path: Path):
    mission_dir = tmp_path / "mission_vite"
    mission_dir.mkdir(parents=True, exist_ok=True)
    mission_id = "m-vite-01"

    # Simulate browser_crawler.py artifact containing script_urls
    crawl_artifact = {
        "script_urls": [
            "https://vite.acme.test/assets/index-11aa22.js",
            "https://evil-cdn.outside.test/ignored.js",
        ]
    }
    (mission_dir / "browser_crawl_account_a.json").write_text(json.dumps(crawl_artifact), encoding="utf-8")

    inline_map = {
        "version": 3,
        "sources": ["vite://app/src/BillingGate.tsx"],
        "sourcesContent": ['export function BillingGate(u: any) { return u.plan === "enterprise" ? "/api/v1/enterprise/export" : null; }\n'],
    }
    b64_map = base64.b64encode(json.dumps(inline_map).encode("utf-8")).decode("ascii")
    vite_index_js = f'import("./AdminChunk-33bb44.js");\n//# sourceMappingURL=data:application/json;base64,{b64_map}\n'
    vite_admin_js = 'export const go = () => fetch("/api/v1/admin/impersonate", { method: "POST" });'
    vite_manifest = {
        "src/main.tsx": {
            "file": "assets/index-11aa22.js",
            "dynamicImports": ["src/SecretPanel.tsx"],
        },
        "src/SecretPanel.tsx": {
            "file": "assets/SecretPanel-55cc66.js",
        },
    }
    vite_secret_js = 'export const k = () => fetch("/internal/feature-flags/override", { method: "PATCH" });'

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://vite.acme.test/.vite/manifest.json":
            return httpx.Response(200, json=vite_manifest)
        if url == "https://vite.acme.test/assets/index-11aa22.js":
            return httpx.Response(200, text=vite_index_js)
        if url == "https://vite.acme.test/assets/AdminChunk-33bb44.js":
            return httpx.Response(200, text=vite_admin_js)
        if url == "https://vite.acme.test/assets/SecretPanel-55cc66.js":
            return httpx.Response(200, text=vite_secret_js)
        return httpx.Response(404, text="not found")

    allowlist = Allowlist(mission_id=mission_id, hosts=["vite.acme.test"], urls=["https://vite.acme.test/"])
    engine = JsBundleReverseEngineer(
        mission_id=mission_id,
        mission_dir=mission_dir,
        allowlist=allowlist,
        config=JsReverseConfig(rate_limit_ms=0),
        transport=httpx.MockTransport(handler),
    )
    report = engine.analyze(target_url="https://vite.acme.test/")

    analyzed = {b["url"] for b in report["bundles_analyzed"]}
    assert "https://vite.acme.test/assets/index-11aa22.js" in analyzed
    assert "https://vite.acme.test/assets/AdminChunk-33bb44.js" in analyzed
    assert "https://vite.acme.test/assets/SecretPanel-55cc66.js" in analyzed
    assert (mission_dir / "src" / "frontend" / "src" / "BillingGate.tsx").exists()

    paths = {r["path"] for r in report["api_routes"]}
    assert "/api/v1/enterprise/export" in paths
    assert "/api/v1/admin/impersonate" in paths
    assert "/internal/feature-flags/override" in paths


# ---------------------------------------------------------------------------
# 4. Size Cap Enforcement & Redirect Scope Enforcement
# ---------------------------------------------------------------------------


def test_size_caps_and_out_of_scope_redirect_blocked(tmp_path: Path):
    mission_dir = tmp_path / "mission_caps"
    mission_id = "m-caps-01"
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested.append(url)
        if url == "https://app.acme.test/huge.js":
            return httpx.Response(200, content=b"A" * 5000, headers={"content-length": "5000"})
        if url == "https://app.acme.test/redirect.js":
            return httpx.Response(302, headers={"location": "https://evil.outside.test/payload.js"})
        return httpx.Response(404)

    allowlist = Allowlist(mission_id=mission_id, hosts=["app.acme.test"])
    cfg = JsReverseConfig(max_bundle_bytes=1024, rate_limit_ms=0, probe_manifests=False, merge_api_graph=False)
    engine = JsBundleReverseEngineer(
        mission_id=mission_id,
        mission_dir=mission_dir,
        allowlist=allowlist,
        config=cfg,
        transport=httpx.MockTransport(handler),
    )
    report = engine.analyze(
        script_urls=[
            "https://app.acme.test/huge.js",
            "https://app.acme.test/redirect.js",
        ],
        load_from_mission=False,
    )

    assert report["stats"]["bundles_analyzed"] == 0
    assert any(s["url"] == "https://app.acme.test/huge.js" for s in report["skipped_oversized"])
    assert any("evil.outside.test" in s["url"] for s in report["skipped_out_of_scope"])
    assert all("evil.outside.test" not in u for u in requested)


# ---------------------------------------------------------------------------
# 5. Adapter & Registry Wiring Tests
# ---------------------------------------------------------------------------


def test_js_reverse_adapter_registry_command_and_parse():
    reg = AdapterRegistry(auto_discover=False)
    adapter = reg.get("js_reverse")
    assert isinstance(adapter, JsReverseAdapter)
    assert reg.get("sourcemap_reverse") is adapter
    assert reg.get("js_re") is adapter
    assert adapter.binary_available() is True

    cmd, _ = adapter.build_command(
        "https://app.acme.test",
        ["--mission-id", "m1", "--mission-dir", "/tmp/m1", "--account", "account_a", "--no-probe-maps", "--unknown", "x"],
    )
    assert cmd[1:4] == ["-m", "harness.tools.js_reverse", "analyze"]
    assert "https://app.acme.test" in cmd
    assert "--mission-id" in cmd
    assert "--no-probe-maps" in cmd
    assert "--unknown" not in cmd

    stealth = adapter.to_stealth_args(["--mission-id", "m1"])
    assert "--rate-limit-ms" in stealth
    assert "--max-bundles" in stealth

    sample_stdout = json.dumps(
        {
            "artifact_path": "/tmp/m1/js_reverse_report.json",
            "unpacked_source_dir": "/tmp/m1/src/frontend",
            "unpacked_files": ["src/App.tsx"],
            "api_routes": [{"method": "POST", "path": "/api/v2/admin/promote"}],
            "graphql_operations": [{"operation_type": "mutation", "operation_name": "PromoteUser"}],
            "client_gates": [{"kind": "role_check", "expression": 'role === "admin"'}],
            "exposed_configs": [{"kind": "supabase_url", "value": "https://demo.supabase.co"}],
            "dom_sinks": [{"sink_type": "dangerouslySetInnerHTML", "severity": "high"}],
            "api_graph": {"routes_merged": 1},
            "stats": {
                "bundles_analyzed": 3,
                "sourcemaps_unpacked": 1,
                "unpacked_files": 1,
                "api_routes": 1,
                "graphql_operations": 1,
                "client_gates": 1,
                "exposed_configs": 1,
                "dom_sinks": 1,
            },
        }
    )
    res = adapter.parse_output(
        target="https://app.acme.test",
        args=[],
        exit_code=0,
        duration_s=1.2,
        stdout=sample_stdout,
        stderr="",
    )
    assert res.exit_code == 0
    assert "POST /api/v2/admin/promote" in res.discovered_endpoints
    assert res.artifact_path == "/tmp/m1/js_reverse_report.json"
    assert "3 bundle(s)" in res.summary_text
    assert res.signals["unpacked_source_dir"] == "/tmp/m1/src/frontend"
