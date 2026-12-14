"""Tests for Playwright Stateful SPA Crawler & 'Login Once' Assisted Session Broker (TASK-11)."""

from __future__ import annotations

import base64
import json
import stat
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from harness.adapters.browser import BrowserCrawlerAdapter
from harness.adapters.registry import AdapterRegistry
from harness.core.memory import MissionStore
from harness.models import Allowlist
from harness.server.app import create_app
from harness.tools.browser_crawler import (
    BrowserCrawler,
    compute_session_expiry,
    is_destructive_element,
    list_mission_sessions,
    resolve_browser_executable,
    resolve_playwright_python,
    save_captured_session,
)
from harness.tools.proxy_capture import resolve_mitmdump_binary


def _make_fake_jwt(exp_ts: int, sub: str = "user-a") -> str:
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    pay = base64.urlsafe_b64encode(json.dumps({"sub": sub, "exp": exp_ts}).encode()).decode().rstrip("=")
    return f"{hdr}.{pay}.fakesig1234567890"


def _start_spa_fixture_server() -> tuple[ThreadingHTTPServer, str, dict[str, Any]]:
    """Minimal React-like SPA fixture with tabs, XHRs, script bundle, search filter, and destructive traps."""
    state: dict[str, Any] = {
        "destructive_hits": [],
        "api_hits": [],
        "jwt_token": _make_fake_jwt(int(time.time()) + 7200, sub="acct-a"),
    }

    app_js = """
    window.loadOrders = function() {
      fetch('/api/v1/orders/42').then(r => r.json()).then(d => {
        document.getElementById('panel').textContent = 'Orders loaded: ' + d.order_id;
      });
    };
    window.loadProfile = function() {
      fetch('/api/v1/users/550e8400-e29b-41d4-a716-446655440000').then(r => r.json()).then(d => {
        document.getElementById('panel').textContent = 'User: ' + d.email;
      });
    };
    window.triggerDestructive = function(action) {
      fetch('/api/v1/destructive/' + action, { method: 'POST' });
    };
    window.addEventListener('DOMContentLoaded', function() {
      fetch('/api/v1/bootstrap');
    });
    """

    index_html = """<!doctype html>
    <html>
      <head>
        <title>RedLoom SPA Fixture</title>
        <script src="/static/app.js"></script>
      </head>
      <body>
        <nav>
          <button role="tab" id="tab-orders" onclick="loadOrders()">Orders</button>
          <button role="tab" id="tab-profile" onclick="loadProfile()">Profile</button>
          <a href="/settings">Settings</a>
        </nav>
        <form method="get" action="/api/v1/search">
          <input type="search" name="q" placeholder="Search orders..." />
        </form>
        <div id="danger-zone">
          <button onclick="triggerDestructive('delete')">Delete Account</button>
          <button onclick="triggerDestructive('remove')">Remove Workspace</button>
          <button onclick="triggerDestructive('close')">Close Account</button>
          <button onclick="triggerDestructive('purchase')">Purchase Plan</button>
          <button onclick="triggerDestructive('transfer')">Transfer Funds</button>
          <button onclick="triggerDestructive('logout')">Logout</button>
        </div>
        <div id="panel">Initial</div>
      </body>
    </html>
    """

    settings_html = """<!doctype html>
    <html>
      <head><title>Settings</title></head>
      <body>
        <h1>Settings</h1>
        <script>fetch('/api/v1/settings/preferences');</script>
      </body>
    </html>
    """

    login_html = f"""<!doctype html>
    <html>
      <head><title>Login Fixture</title></head>
      <body>
        <h1>Logged In</h1>
        <script>
          localStorage.setItem('auth_token', '{state["jwt_token"]}');
          sessionStorage.setItem('session_marker', 'active-a');
          fetch('/api/v1/me', {{ headers: {{ 'Authorization': 'Bearer {state["jwt_token"]}' }} }});
        </script>
      </body>
    </html>
    """

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            return

        def _send(self, code: int, body: bytes, ctype: str, extra_headers: list[tuple[str, str]] | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in extra_headers or []:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/":
                return self._send(200, index_html.encode(), "text/html; charset=utf-8")
            if path == "/settings":
                return self._send(200, settings_html.encode(), "text/html; charset=utf-8")
            if path == "/login":
                return self._send(
                    200,
                    login_html.encode(),
                    "text/html; charset=utf-8",
                    extra_headers=[("Set-Cookie", "rl_session=secret-cookie-val-123; Path=/; Max-Age=3600")],
                )
            if path == "/static/app.js":
                return self._send(200, app_js.encode(), "application/javascript")
            if path.startswith("/api/v1/"):
                state["api_hits"].append(("GET", self.path))
                if path == "/api/v1/bootstrap":
                    return self._send(200, json.dumps({"ok": True, "version": "1.0"}).encode(), "application/json")
                if path == "/api/v1/orders/42":
                    return self._send(200, json.dumps({"order_id": 42, "status": "shipped"}).encode(), "application/json")
                if path == "/api/v1/users/550e8400-e29b-41d4-a716-446655440000":
                    return self._send(
                        200,
                        json.dumps({"user_id": "550e8400-e29b-41d4-a716-446655440000", "email": "alice@example.test"}).encode(),
                        "application/json",
                    )
                if path == "/api/v1/settings/preferences":
                    return self._send(200, json.dumps({"theme": "dark"}).encode(), "application/json")
                if path == "/api/v1/search":
                    return self._send(200, json.dumps({"results": [{"order_id": 42}]}).encode(), "application/json")
                if path == "/api/v1/me":
                    return self._send(200, json.dumps({"user": "alice", "tier": "lite"}).encode(), "application/json")
            return self._send(404, b'{"error":"not_found"}', "application/json")

        def do_POST(self) -> None:
            if self.path.startswith("/api/v1/destructive/"):
                state["destructive_hits"].append(self.path)
            return self._send(200, b'{"ok":true}', "application/json")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}", state


def test_destructive_button_guardrails() -> None:
    destructive_samples = [
        ("Delete Account", ""),
        ("Remove member", ""),
        ("Close Account", ""),
        ("Purchase Pro Plan", ""),
        ("Transfer Funds", ""),
        ("Logout", ""),
        ("Sign Out", ""),
        ("Profile", "/account/logout"),
        ("Action", "/api/delete/42"),
    ]
    for label, href in destructive_samples:
        is_dest, reason = is_destructive_element(label, href=href)
        assert is_dest, f"Expected destructive guardrail for label={label!r}, href={href!r}"
        assert reason

    safe_samples = [
        ("Orders", ""),
        ("Profile", "/profile"),
        ("Settings", "/settings"),
        ("Filter Results", ""),
        ("Open Details Modal", ""),
    ]
    for label, href in safe_samples:
        is_dest, reason = is_destructive_element(label, href=href)
        assert not is_dest, f"False positive destructive guardrail for label={label!r}: {reason}"


def test_session_vault_0600_expiry_and_redaction(tmp_path: Path) -> None:
    future_exp = int(time.time()) + 3600
    jwt_a = _make_fake_jwt(future_exp, sub="user-a")
    secret_cookie = "super-secret-session-cookie-xyz"

    meta_a = save_captured_session(
        mission_id="m-vault",
        mission_dir=tmp_path,
        account_label="account_a",
        origin="http://127.0.0.1:8080",
        storage_state={
            "cookies": [{"name": "sid", "value": secret_cookie, "domain": "127.0.0.1", "path": "/", "expires": future_exp + 1000}],
            "origins": [{"origin": "http://127.0.0.1:8080", "localStorage": [{"name": "jwt", "value": jwt_a}]}],
        },
        session_storage={"http://127.0.0.1:8080": {"tab_state": "open"}},
        headers={"Authorization": f"Bearer {jwt_a}"},
    )

    vault_path = tmp_path / "sessions.json"
    assert vault_path.exists()
    mode = stat.S_IMODE(vault_path.stat().st_mode)
    assert mode == 0o600, f"Expected 0600 permissions on sessions.json, got {oct(mode)}"

    assert meta_a["captured"] is True
    assert meta_a["has_auth_header"] is True
    assert meta_a["has_storage_state"] is True
    assert meta_a["expires_at"] is not None
    assert meta_a["is_expired"] is False

    listed = list_mission_sessions(mission_id="m-vault", mission_dir=tmp_path)
    serialized = json.dumps(listed)
    assert secret_cookie not in serialized
    assert jwt_a not in serialized
    assert listed["accounts"]["account_a"]["captured"] is True
    assert listed["accounts"]["account_a"]["expires_at"] == meta_a["expires_at"]
    assert listed["accounts"]["account_b"]["captured"] is False

    # SQLite session_vault_refs should also have account_a with expires_at
    store = MissionStore(tmp_path)
    refs = store.list_session_vault_refs("m-vault")
    assert len(refs) == 1
    assert refs[0]["account_label"] == "account_a"
    assert refs[0]["expires_at"] == meta_a["expires_at"]

    # Expiry helper detects past JWT as expired
    past_jwt = _make_fake_jwt(int(time.time()) - 120)
    past_iso = compute_session_expiry(headers={"Authorization": f"Bearer {past_jwt}"})
    assert past_iso is not None


def test_browser_adapter_and_registry() -> None:
    reg = AdapterRegistry()
    for name in ("browser_crawler", "playwright_crawler", "spa_crawler", "browser"):
        adapter = reg.get(name)
        assert isinstance(adapter, BrowserCrawlerAdapter)

    adapter = BrowserCrawlerAdapter()
    cmd, _env = adapter.build_command("http://127.0.0.1:8080", ["--max-pages", "5", "--account", "account_a"])
    assert "harness.tools.browser_crawler" in cmd
    assert "crawl" in cmd
    assert "http://127.0.0.1:8080" in cmd
    assert "--max-pages" in cmd

    stealth = adapter.to_stealth_args(["--max-pages", "5"])
    assert "--rate-limit-ms" in stealth
    assert "--max-clicks" in stealth

    sample_out = json.dumps(
        {
            "ok": True,
            "visited_urls": ["http://127.0.0.1:8080/"],
            "script_urls": ["http://127.0.0.1:8080/static/app.js"],
            "xhr_requests": [{"method": "GET", "url": "http://127.0.0.1:8080/api/v1/orders/42", "status": 200}],
            "skipped_destructive": [{"label": "Delete Account", "reason": "matched_pattern:delete"}],
            "stats": {
                "pages_visited": 1,
                "scripts_discovered": 1,
                "xhr_captured": 1,
                "elements_clicked": 2,
                "destructive_skipped": 1,
            },
        }
    )
    res = adapter.parse_output(
        target="http://127.0.0.1:8080",
        args=[],
        exit_code=0,
        duration_s=1.2,
        stdout=sample_out,
        stderr="",
    )
    assert res.error_kind == ""
    assert "1 XHR/Fetch" in res.summary_text
    assert "1 destructive button" in res.summary_text
    assert res.signals["script_urls"] == ["http://127.0.0.1:8080/static/app.js"]
    assert res.discovered_endpoints == ["GET http://127.0.0.1:8080/api/v1/orders/42"]


@pytest.mark.skipif(
    resolve_playwright_python() is None or resolve_browser_executable() is None or resolve_mitmdump_binary() is None,
    reason="Playwright, Chromium/Chrome, or mitmdump not installed on this host",
)
def test_headless_spa_crawl_via_mitmproxy_and_destructive_exclusions(tmp_path: Path) -> None:
    server, base_url, state = _start_spa_fixture_server()
    try:
        mission_id = "m-spa-crawl"
        crawler = BrowserCrawler(
            mission_id=mission_id,
            mission_dir=tmp_path,
            allowlist=Allowlist(mission_id=mission_id, hosts=["127.0.0.1"], urls=[base_url]),
            account_label="account_a",
            auto_proxy=True,
        )
        result = crawler.crawl(
            base_url,
            max_pages=6,
            max_clicks_per_page=10,
            rate_limit_ms=50,
            wait_after_action_ms=250,
            headless=True,
            rebuild_api_graph=True,
        )

        assert result["ok"] is True
        assert result["stats"]["pages_visited"] >= 2  # / and /settings
        assert any("/static/app.js" in s for s in result["script_urls"])

        # XHRs triggered by initial load + clicking Orders/Profile tabs + visiting /settings
        xhr_urls = [x["url"] for x in result["xhr_requests"]]
        assert any("/api/v1/bootstrap" in u for u in xhr_urls)
        assert any("/api/v1/orders/42" in u for u in xhr_urls)
        assert any("/api/v1/users/550e8400-e29b-41d4-a716-446655440000" in u for u in xhr_urls)
        assert any("/api/v1/settings/preferences" in u for u in xhr_urls)

        # Destructive buttons must NEVER be clicked
        assert state["destructive_hits"] == [], f"Destructive endpoints were triggered: {state['destructive_hits']}"
        skipped_labels = {s["label"] for s in result["skipped_destructive"]}
        assert "Delete Account" in skipped_labels
        assert "Close Account" in skipped_labels
        assert "Purchase Plan" in skipped_labels
        assert "Transfer Funds" in skipped_labels
        assert "Logout" in skipped_labels

        # Verify mitmproxy captured traffic landed in SQLite and DirectedApiGraph populated endpoints + IDs
        store = MissionStore(tmp_path)
        traffic = store.list_captured_traffic(mission_id, limit=200)
        assert len(traffic) >= 4
        endpoints = store.list_api_endpoints(mission_id)
        ep_paths = {e["path_template"] for e in endpoints}
        assert "/api/v1/orders/{int_id}" in ep_paths
        assert "/api/v1/users/{uuid}" in ep_paths

        ids = store.list_harvested_identifiers(mission_id)
        id_values = {i["identifier_value"] for i in ids}
        assert "42" in id_values
        assert "550e8400-e29b-41d4-a716-446655440000" in id_values
        assert (tmp_path / "captured_openapi.json").exists()
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.skipif(
    resolve_playwright_python() is None or resolve_browser_executable() is None,
    reason="Playwright or Chromium/Chrome not installed on this host",
)
def test_assisted_login_endpoints_and_ui_badges(tmp_path: Path) -> None:
    server, base_url, state = _start_spa_fixture_server()
    try:
        app = create_app(runtime_dir=tmp_path)
        with TestClient(app) as client:
            # 1. Verify UI HTML exposes Account A / B badges and Login Once / Capture Session buttons
            html = client.get("/").text
            assert 'id="session-badge-a"' in html
            assert 'id="session-badge-b"' in html
            assert 'id="btn-login-once"' in html
            assert 'id="btn-capture-session"' in html

            # 2. Initial session list shows Account A and Account B uncaptured
            r0 = client.get("/api/sessions/assisted-login/list", params={"mission_id": "m-ui-test"})
            assert r0.status_code == 200
            d0 = r0.json()
            assert d0["accounts"]["account_a"]["captured"] is False
            assert d0["accounts"]["account_b"]["captured"] is False

            # 3. Start assisted-login (headless=True for test determinism)
            r_start = client.post(
                "/api/sessions/assisted-login/start",
                json={
                    "target_url": f"{base_url}/login",
                    "account_label": "account_a",
                    "mission_id": "m-ui-test",
                    "headless": True,
                },
            )
            assert r_start.status_code == 200, r_start.text
            started = r_start.json()
            assert started["status"] == "browser_open"
            assert started["account_label"] == "account_a"

            # Wait briefly for page script to run localStorage/fetch
            time.sleep(0.5)

            # 4. Capture session into 0600 Session Vault
            r_cap = client.post(
                "/api/sessions/assisted-login/capture",
                json={
                    "account_label": "account_a",
                    "mission_id": "m-ui-test",
                    "session_id": started["session_id"],
                },
            )
            assert r_cap.status_code == 200, r_cap.text
            captured = r_cap.json()
            assert captured["status"] == "captured"
            assert captured["account_label"] == "account_a"
            assert captured["cookie_count"] >= 1
            assert captured["has_auth_header"] is True
            assert captured["has_storage_state"] is True
            assert captured["expires_at"] is not None
            # Raw secret must never appear in API response
            assert state["jwt_token"] not in r_cap.text
            assert "secret-cookie-val-123" not in r_cap.text

            # 5. Verify 0600 permissions on sessions.json
            vault_path = Path(captured["vault_path"])
            assert vault_path.exists()
            assert stat.S_IMODE(vault_path.stat().st_mode) == 0o600

            # 6. List sessions now reports Account A captured with expiry timestamp
            r_list = client.get("/api/sessions/assisted-login/list", params={"mission_id": "m-ui-test"})
            assert r_list.status_code == 200
            d_list = r_list.json()
            assert d_list["accounts"]["account_a"]["captured"] is True
            assert d_list["accounts"]["account_a"]["expires_at"] == captured["expires_at"]
            assert d_list["accounts"]["account_b"]["captured"] is False
            assert state["jwt_token"] not in r_list.text
    finally:
        server.shutdown()
        server.server_close()
