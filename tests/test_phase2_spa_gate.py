"""Phase 2 Exit Gate: SPA API & Object-ID Discovery Verification (TASK-13).

Validates the full Phase 2 pipeline:
  Playwright (`BrowserCrawler`) -> `mitmproxy` (`ProxyCaptureDaemon`)
  -> `JsBundleReverseEngineer` -> `DirectedApiGraph` (SQLite)
  -> `captured_openapi.json` -> `SchemathesisAdapter`

Includes:
- Deterministic offline unit tests (always run without Docker/network).
- Live integration gate tests against local loopback OWASP Juice Shop
  (`127.0.0.1:18082`) and OWASP crAPI (`127.0.0.1:18888`), asserting >=85%
  endpoint discovery coverage against `benchmarks/catalog.yaml`, populated
  SQLite `harvested_identifiers` & `js_bundle` routes, and clean ingestion of
  `captured_openapi.json` by `SchemathesisAdapter`.
"""

from __future__ import annotations

import json
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import pytest

from harness.adapters.schemathesis_adapter import SchemathesisAdapter
from harness.core.api_graph import DirectedApiGraph, normalize_path_template
from harness.core.benchmark_catalog import BenchmarkTarget, load_benchmark_catalog
from harness.core.memory import MissionStore
from harness.models import Allowlist
from harness.tools.browser_crawler import (
    BrowserCrawler,
    resolve_browser_executable,
    resolve_playwright_python,
    save_captured_session,
)
from harness.tools.proxy_capture import ProxyCaptureDaemon
from harness.tools.js_reverse import (
    JsBundleReverseEngineer,
    JsReverseConfig,
    extract_api_routes,
    resolve_composed_api_routes,
)

PHASE2_MIN_COVERAGE_PCT = 85.0


def match_known_endpoints(
    known_endpoints: list[str],
    discovered_paths: set[str],
) -> tuple[list[str], list[str], float]:
    """Compare ground-truth endpoint paths against discovered DirectedApiGraph path templates."""
    norm_discovered = {p.rstrip("/").lower() or "/" for p in discovered_paths}
    matched: list[str] = []
    missed: list[str] = []
    for raw_ep in known_endpoints:
        raw_clean = raw_ep.rstrip("/").lower() or "/"
        norm_clean = normalize_path_template(raw_ep).rstrip("/").lower() or "/"
        hit = (
            raw_clean in norm_discovered
            or norm_clean in norm_discovered
            or any(dp.startswith(norm_clean + "/") for dp in norm_discovered if norm_clean != "/")
        )
        if hit:
            matched.append(raw_ep)
        else:
            missed.append(raw_ep)
    total = len(known_endpoints)
    pct = round((len(matched) / total) * 100.0, 1) if total else 0.0
    return matched, missed, pct


def _is_target_reachable(url: str, timeout: float = 2.0) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return 200 <= int(resp.status) < 500
    except Exception:
        return False


def _capture_juice_shop_session(target: BenchmarkTarget) -> dict[str, Any]:
    acct = target.accounts[0]
    resp = httpx.post(
        f"{target.url.rstrip('/')}/rest/user/login",
        json={"email": acct.email, "password": acct.password},
        timeout=10.0,
    )
    resp.raise_for_status()
    auth = (resp.json() or {}).get("authentication") or {}
    token = str(auth.get("token") or "")
    bid = auth.get("bid")
    parsed = urlparse(target.url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    return {
        "origin": origin,
        "headers": {"Authorization": f"Bearer {token}"} if token else {},
        "storage_state": {
            "cookies": [
                {"name": "token", "value": token, "domain": parsed.hostname, "path": "/"}
            ]
            if token
            else [],
            "origins": [
                {
                    "origin": origin,
                    "localStorage": [{"name": "token", "value": token}] if token else [],
                }
            ],
        },
        "session_storage": {origin: {"bid": str(bid)}} if bid is not None else {},
    }


def _capture_crapi_session(
    target: BenchmarkTarget,
    *,
    proxy_url: str = "",
) -> dict[str, Any]:
    """Authenticate via crAPI's real login UI (automated 'Login Once') through mitmproxy."""
    # Prefer the regular subscriber account so shop/forum/vehicle views are accessible
    acct = next((a for a in target.accounts if a.role != "admin"), target.accounts[0])
    if acct.signup_required:
        try:
            httpx.post(
                f"{target.url.rstrip('/')}/identity/api/auth/signup",
                json={
                    "name": "Phase2 Gate User",
                    "email": acct.email,
                    "number": "5551234567",
                    "password": acct.password,
                },
                timeout=10.0,
            )
        except Exception:
            pass

    # Also grab bearer token via login API for Schemathesis header auth
    token = ""
    try:
        lr = httpx.post(
            f"{target.url.rstrip('/')}/identity/api/auth/login",
            json={"email": acct.email, "password": acct.password},
            timeout=10.0,
        )
        if lr.status_code == 200:
            token = str((lr.json() or {}).get("token") or "")
    except Exception:
        pass

    py_bin = resolve_playwright_python()
    browser_bin = resolve_browser_executable()
    assert py_bin is not None, "Playwright Python interpreter required for crAPI UI session capture"

    helper_code = (
        "import json, sys\n"
        "from playwright.sync_api import sync_playwright\n"
        "url, email, password, exe, proxy = sys.argv[1:6]\n"
        "with sync_playwright() as p:\n"
        "    kw = {'headless': True, 'args': ['--no-sandbox']}\n"
        "    if exe: kw['executable_path'] = exe\n"
        "    if proxy: kw['proxy'] = {'server': proxy}\n"
        "    b = p.chromium.launch(**kw)\n"
        "    ctx = b.new_context(ignore_https_errors=True)\n"
        "    page = ctx.new_page()\n"
        "    page.goto(url.rstrip('/') + '/login', wait_until='domcontentloaded', timeout=15000)\n"
        "    page.wait_for_selector('input', timeout=8000)\n"
        "    page.fill('input[placeholder*=\"Email\" i], input[type=\"email\"], input#basic_email', email)\n"
        "    page.fill('input[type=\"password\"], input#basic_password', password)\n"
        "    page.click('button[type=\"submit\"]')\n"
        "    page.wait_for_timeout(2500)\n"
        "    print(json.dumps(ctx.storage_state()))\n"
        "    b.close()\n"
    )
    proc = subprocess.run(
        [str(py_bin), "-c", helper_code, target.url, acct.email, acct.password, str(browser_bin or ""), proxy_url],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"crAPI UI login failed: {proc.stderr[:400]}"
    storage_state = json.loads(proc.stdout.strip().splitlines()[-1])

    parsed = urlparse(target.url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    return {
        "origin": origin,
        "headers": {"Authorization": f"Bearer {token}"} if token else {},
        "storage_state": storage_state,
        "session_storage": {},
    }


def run_phase2_pipeline_for_target(
    target: BenchmarkTarget,
    mission_dir: Path,
) -> dict[str, Any]:
    """Execute the full Phase 2 SPA discovery + OpenAPI + Schemathesis pipeline against a target."""
    t0 = time.monotonic()
    mission_id = f"phase2-gate-{target.id}"
    parsed = urlparse(target.url)
    allowlist = Allowlist(
        mission_id=mission_id,
        hosts=[parsed.hostname or "127.0.0.1"],
        urls=[target.url],
    )
    store = MissionStore(mission_dir)
    store.create_mission(
        mission_id=mission_id,
        prompt=f"Phase 2 SPA exit gate verification for {target.id}",
        target=target.url,
        autonomy_mode="autonomous",
    )

    # Start mission mitmproxy so both login ("Login Once") and SPA crawl land in captured_traffic
    proxy = ProxyCaptureDaemon(
        mission_id=mission_id,
        mission_dir=mission_dir,
        allowlist=allowlist,
        default_account_label="account_a",
    )
    proxy_status = proxy.start()
    proxy_url = str(proxy_status.get("proxy_url") or "")
    try:
        if target.id == "juice-shop":
            sess = _capture_juice_shop_session(target)
        else:
            sess = _capture_crapi_session(target, proxy_url=proxy_url)

        save_captured_session(
            mission_id=mission_id,
            mission_dir=mission_dir,
            account_label="account_a",
            origin=sess["origin"],
            storage_state=sess["storage_state"],
            session_storage=sess["session_storage"],
            headers=sess["headers"],
        )

        # 1. Playwright SPA crawl routed through mitmproxy
        crawler = BrowserCrawler(
            mission_id=mission_id,
            mission_dir=mission_dir,
            allowlist=allowlist,
            account_label="account_a",
            proxy_url=proxy_url,
            auto_proxy=False,
        )
        crawl_res = crawler.crawl(
            target.url,
            max_pages=8,
            max_clicks_per_page=6,
            rate_limit_ms=50,
            wait_after_action_ms=300,
            timeout_ms=10000,
            headless=True,
            rebuild_api_graph=True,
            process_timeout_s=90.0,
        )
    finally:
        proxy.stop()

    # 2. JS Bundle & SourceMap reverse engineering merged into DirectedApiGraph
    js_eng = JsBundleReverseEngineer(
        mission_id=mission_id,
        mission_dir=mission_dir,
        allowlist=allowlist,
        account_label="account_a",
        config=JsReverseConfig(max_bundles=60, rate_limit_ms=10, merge_api_graph=True),
    )
    js_res = js_eng.analyze(
        target_url=target.url,
        script_urls=crawl_res.get("script_urls") or [],
    )

    # 3. Inspect SQLite API Graph & harvested identifiers
    endpoints = store.list_api_endpoints(mission_id, limit=2000)
    identifiers = store.list_harvested_identifiers(mission_id, limit=2000)
    discovered_paths = {ep["path_template"] for ep in endpoints}
    js_bundle_endpoints = [ep for ep in endpoints if ep.get("source") == "js_bundle"]
    proxy_endpoints = [ep for ep in endpoints if ep.get("source") != "js_bundle"]

    matched, missed, coverage_pct = match_known_endpoints(target.known_endpoints, discovered_paths)

    # 4. Export captured_openapi.json & verify SchemathesisAdapter acceptance
    graph = DirectedApiGraph(store, mission_id)
    openapi_path = graph.export_openapi()
    spec = json.loads(openapi_path.read_text(encoding="utf-8"))

    adapter = SchemathesisAdapter()
    cmd, env = adapter.build_command(
        str(openapi_path),
        [
            "--url",
            target.url,
            "--session-file",
            str(mission_dir / "sessions.json"),
            "--account",
            "account_a",
            "--max-examples",
            "1",
            "--max-time",
            "15",
            "--rate-limit",
            "10/s",
            "--checks",
            "not_a_server_error",
            "--phases",
            "fuzzing",
        ],
    )
    st_proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=45)
    duration_sec = round(time.monotonic() - t0, 1)

    return {
        "target_id": target.id,
        "duration_sec": duration_sec,
        "pages_visited": len(crawl_res.get("visited_urls") or []),
        "script_urls": len(crawl_res.get("script_urls") or []),
        "js_stats": js_res.get("stats") or {},
        "total_endpoints": len(endpoints),
        "proxy_endpoints": len(proxy_endpoints),
        "js_bundle_endpoints": len(js_bundle_endpoints),
        "harvested_identifiers": len(identifiers),
        "matched": matched,
        "missed": missed,
        "coverage_pct": coverage_pct,
        "openapi_path": str(openapi_path),
        "openapi_spec": spec,
        "schemathesis_returncode": st_proc.returncode,
        "schemathesis_stdout": st_proc.stdout or "",
        "schemathesis_stderr": st_proc.stderr or "",
    }


# ---------------------------------------------------------------------------
# Deterministic Unit Tests (Always Run Offline)
# ---------------------------------------------------------------------------


def test_js_reverse_extracts_relative_and_composed_microservice_routes() -> None:
    """Verify js_reverse resolves relative API strings, <param> tokens, and cross-file service prefixes."""
    config_src = """
    export const envCfg = {
      IDENTITY_SERVICE: "identity/",
      WORKSHOP_SERVICE: "workshop/",
      COMMUNITY_SERVICE: "community/",
    };
    """
    constants_src = """
    export const APIService = {
      IDENTITY_SERVICE: envCfg.IDENTITY_SERVICE,
      WORKSHOP_SERVICE: envCfg.WORKSHOP_SERVICE,
      COMMUNITY_SERVICE: envCfg.COMMUNITY_SERVICE,
    };
    export const requestURLS = {
      LOGIN: "api/auth/login",
      APPLY_COUPON: "api/shop/apply_coupon",
      GET_POST_BY_ID: "api/v2/community/posts/<postId>",
    };
    """
    saga_src = """
    async function login() {
      const url = APIService.IDENTITY_SERVICE + requestURLS.LOGIN;
      return fetch(url, { method: "POST" });
    }
    async function applyCoupon() {
      const url = `${APIService.WORKSHOP_SERVICE}${requestURLS.APPLY_COUPON}`;
      return fetch(url, { method: "POST" });
    }
    async function getPost() {
      const url = APIService.COMMUNITY_SERVICE + requestURLS.GET_POST_BY_ID;
      return fetch(url);
    }
    async function chatAsk() {
      const url = APIService.WORKSHOP_SERVICE + "api/shop/products";
      return fetch(url);
    }
    """

    rel_routes, _ = extract_api_routes(constants_src, source_name="APIConstant.ts")
    rel_paths = {r["path"] for r in rel_routes}
    assert "/api/auth/login" in rel_paths
    assert "/api/v2/community/posts/{postId}" in rel_paths

    composed = resolve_composed_api_routes(
        [("config.ts", config_src), ("APIConstant.ts", constants_src), ("saga.ts", saga_src)],
        origin="http://127.0.0.1:18888",
    )
    composed_paths = {r["path"] for r in composed}
    assert "/identity/api/auth/login" in composed_paths
    assert "/workshop/api/shop/apply_coupon" in composed_paths
    assert "/community/api/v2/community/posts/{postId}" in composed_paths
    assert "/workshop/api/shop/products" in composed_paths


def test_phase2_coverage_matcher_normalizes_parameterized_paths() -> None:
    """Ground-truth endpoint matcher recognizes exact, parameterized, and prefix-parameterized routes."""
    known = [
        "/rest/products/search",
        "/rest/basket/1",
        "/api/BasketItems",
        "/api/Feedbacks",
        "/ftp",
    ]
    discovered = {
        "/rest/products/search",
        "/rest/basket/{int_id}",
        "/api/BasketItems",
        "/api/Feedbacks",
    }
    matched, missed, pct = match_known_endpoints(known, discovered)
    assert len(matched) == 4
    assert missed == ["/ftp"]
    assert pct == 80.0


def test_captured_openapi_stub_schema_and_schemathesis_command(tmp_path: Path) -> None:
    """DirectedApiGraph exports valid OpenAPI 3.0.3 consumed by SchemathesisAdapter with session auth."""
    mission_id = "unit-p2-openapi"
    store = MissionStore(tmp_path)
    store.create_mission(mission_id=mission_id, prompt="unit", target="http://127.0.0.1:18082", autonomy_mode="autonomous")

    save_captured_session(
        mission_id=mission_id,
        mission_dir=tmp_path,
        account_label="account_a",
        origin="http://127.0.0.1:18082",
        storage_state={"cookies": [], "origins": []},
        headers={"Authorization": "Bearer unit-test-jwt-token"},
    )

    graph = DirectedApiGraph(store, mission_id)
    graph.register_discovered_endpoint(
        origin="http://127.0.0.1:18082",
        method="GET",
        path="/rest/basket/1",
        source="proxy_capture",
    )
    graph.register_discovered_endpoint(
        origin="http://127.0.0.1:18082",
        method="POST",
        path="/rest/user/login",
        source="js_bundle",
    )
    spec_path = graph.export_openapi()
    assert spec_path.exists()
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    assert spec["openapi"].startswith("3.0.")
    assert "/rest/basket/{int_id}" in spec["paths"]
    assert "/rest/user/login" in spec["paths"]

    adapter = SchemathesisAdapter()
    cmd, _env = adapter.build_command(
        str(spec_path),
        [
            "--url",
            "http://127.0.0.1:18082",
            "--session-file",
            str(tmp_path / "sessions.json"),
            "--account",
            "account_a",
            "--rate-limit",
            "5/s",
        ],
    )
    assert "run" in cmd
    assert str(spec_path) in cmd
    assert "--url" in cmd
    assert any("Authorization: Bearer unit-test-jwt-token" in tok for tok in cmd)


# ---------------------------------------------------------------------------
# Live Phase 2 Exit Gate Integration Tests (crAPI & Juice Shop)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("target_id", ["juice-shop", "crapi"])
def test_phase2_spa_exit_gate_live(target_id: str, tmp_path: Path) -> None:
    """Verify >=85% SPA API coverage, SQLite object IDs & JS routes, and Schemathesis OpenAPI ingestion."""
    catalog = load_benchmark_catalog()
    target = catalog.by_id()[target_id]
    if not _is_target_reachable(target.health_url):
        pytest.skip(f"Local benchmark target {target_id} ({target.health_url}) is not running")

    res = run_phase2_pipeline_for_target(target, tmp_path)

    assert res["coverage_pct"] >= PHASE2_MIN_COVERAGE_PCT, (
        f"{target_id} discovery coverage {res['coverage_pct']}% < {PHASE2_MIN_COVERAGE_PCT}% "
        f"(matched={res['matched']}, missed={res['missed']})"
    )
    assert res["js_bundle_endpoints"] > 0, f"{target_id}: expected hidden JS routes in SQLite api_endpoints"
    assert res["harvested_identifiers"] > 0, f"{target_id}: expected object IDs in SQLite harvested_identifiers"

    spec = res["openapi_spec"]
    assert spec.get("openapi", "").startswith("3.0.")
    assert len(spec.get("paths") or {}) > 0

    # Schemathesis exit 0 (all passed) or 1 (target failures found during fuzzing) both prove clean schema ingestion
    assert res["schemathesis_returncode"] in (0, 1), (
        f"{target_id}: Schemathesis failed to ingest captured_openapi.json "
        f"(rc={res['schemathesis_returncode']}): {res['schemathesis_stderr'][:400]}"
    )
    assert "Loaded specification" in res["schemathesis_stdout"]
