"""Tests for managed mitmproxy capture daemon, ScopeGuard filtering, and Session Vault (TASK-09)."""

from __future__ import annotations

import json
import os
import stat
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from harness.adapters.schemathesis_adapter import load_session_auth_headers
from harness.core.memory import MissionStore
from harness.models import Allowlist
from harness.tools.mitm_capture_addon import (
    REDACTED,
    detect_graphql,
    extract_session_secrets,
    is_url_in_scope,
    normalize_path,
    redact_body,
    redact_headers,
    update_session_vault,
)
from harness.tools.proxy_capture import ProxyCaptureDaemon, build_scope_policy, resolve_mitmdump_binary


class _DemoHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - silence test server stdout
        return

    def do_GET(self) -> None:
        if self.path.startswith("/api/v2/orders/"):
            body = json.dumps(
                {
                    "order_id": 48291,
                    "status": "paid",
                    "access_token": "resp-token-secret-1234567890",
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "sid=server-cookie-999; HttpOnly; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = json.dumps({"ok": True, "path": self.path}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        _raw = self.rfile.read(length) if length > 0 else b""
        body = json.dumps({"data": {"invoice": {"id": 7, "total": 420}}}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_test_server(bind_host: str) -> tuple[HTTPServer, threading.Thread, int]:
    srv = HTTPServer((bind_host, 0), _DemoHandler)
    port = int(srv.server_address[1])
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t, port


def test_scope_policy_and_url_filtering() -> None:
    allowlist = Allowlist(
        mission_id="m-scope",
        hosts=["api.example.test", "*.staging.example.test"],
        urls=["http://127.0.0.1:18888"],
        cidrs=["10.10.0.0/24"],
        excluded_hosts=["admin.staging.example.test"],
    )
    policy = build_scope_policy(allowlist, excluded_paths=["/logout", "/internal/health"])

    assert is_url_in_scope("https://api.example.test/v1/users/12", policy) is True
    assert is_url_in_scope("https://app.staging.example.test/orders", policy) is True
    assert is_url_in_scope("http://127.0.0.1:18888/identity/api/auth/login", policy) is True
    assert is_url_in_scope("http://10.10.0.42:8080/api", policy) is True

    # Excluded hosts, excluded paths, out-of-scope third-party domains must be rejected
    assert is_url_in_scope("https://admin.staging.example.test/panel", policy) is False
    assert is_url_in_scope("https://api.example.test/logout", policy) is False
    assert is_url_in_scope("https://api.example.test/internal/health", policy) is False
    assert is_url_in_scope("https://analytics.google.com/collect", policy) is False
    assert is_url_in_scope("https://cdn.thirdparty.invalid/app.js", policy) is False


def test_path_normalization_graphql_detection_and_redaction() -> None:
    assert normalize_path("/api/v2/orders/48291?expand=items") == "/api/v2/orders/{int_id}"
    assert (
        normalize_path("/users/550e8400-e29b-41d4-a716-446655440000/profile")
        == "/users/{uuid}/profile"
    )
    assert normalize_path("/files/0123456789abcdef01234567/meta") == "/files/{hex_id}/meta"

    is_gql, op = detect_graphql(
        "https://app.test/graphql",
        {"Content-Type": "application/json"},
        json.dumps({"operationName": "GetUserOrders", "query": "query GetUserOrders { orders { id } }"}),
    )
    assert is_gql is True
    assert op == "GetUserOrders"

    is_gql2, op2 = detect_graphql(
        "https://app.test/api/query",
        {"Content-Type": "application/json"},
        json.dumps({"query": "mutation UpdateEmail($e: String!) { updateEmail(email: $e) }"}),
    )
    assert is_gql2 is True
    assert op2 == "UpdateEmail"

    is_gql3, op3 = detect_graphql("https://app.test/api/v1/products", {"Content-Type": "application/json"}, "{}")
    assert is_gql3 is False
    assert op3 == ""

    red_hdrs = redact_headers(
        {
            "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
            "Cookie": "sid=abc123",
            "X-CSRF-Token": "csrf-val",
            "Accept": "application/json",
        }
    )
    assert red_hdrs["Authorization"] == REDACTED
    assert red_hdrs["Cookie"] == REDACTED
    assert red_hdrs["X-CSRF-Token"] == REDACTED
    assert red_hdrs["Accept"] == "application/json"

    red_body = redact_body(
        json.dumps({"email": "alice@test", "password": "MyPassword123!", "access_token": "tok-secret-999"}),
        "application/json",
    )
    assert "MyPassword123!" not in red_body
    assert "tok-secret-999" not in red_body
    assert "alice@test" in red_body

    assert redact_body("binarybytes", "image/png").startswith("<binary content omitted:")


def test_session_vault_permissions_and_mission_store_crud(tmp_path: Path) -> None:
    store = MissionStore(tmp_path)
    store.create_mission(mission_id="m-crud", prompt="test", target="http://127.0.0.1:9999")

    row_id = store.add_captured_traffic(
        "m-crud",
        account_label="account_a",
        method="POST",
        url="http://127.0.0.1:9999/graphql",
        normalized_path="/graphql",
        request_headers={"Content-Type": "application/json", "Authorization": REDACTED},
        request_body='{"query":"query Viewer { viewer { id } }"}',
        response_status=200,
        response_headers={"Content-Type": "application/json"},
        response_body_excerpt='{"data":{"viewer":{"id":1}}}',
        content_type="application/json",
        is_graphql=True,
        graphql_op_name="Viewer",
    )
    assert row_id > 0
    assert store.count_captured_traffic("m-crud") == 1
    assert store.count_captured_traffic("m-crud", account_label="account_a") == 1
    assert store.count_captured_traffic("m-crud", account_label="account_b") == 0

    rows = store.list_captured_traffic("m-crud", is_graphql=True)
    assert len(rows) == 1
    assert rows[0]["graphql_op_name"] == "Viewer"
    assert rows[0]["request_headers"]["Authorization"] == REDACTED

    vault_path = tmp_path / "sessions.json"
    secrets = extract_session_secrets(
        {"Authorization": "Bearer secret-jwt-1234567890", "Cookie": "sid=cookie-val", "X-CSRF-Token": "csrf-1"},
        [("Set-Cookie", "refresh=ref-val; HttpOnly")],
    )
    meta = update_session_vault(vault_path, "account_a", "http://127.0.0.1:9999", secrets)
    assert meta is not None
    assert stat.S_IMODE(vault_path.stat().st_mode) == 0o600

    store.upsert_session_vault_ref(
        "m-crud",
        account_label="account_a",
        vault_path=meta["vault_path"],
        origin=meta["origin"],
        token_kinds=meta["token_kinds"],
        cookie_names=meta["cookie_names"],
        header_names=meta["header_names"],
    )
    refs = store.list_session_vault_refs("m-crud")
    assert len(refs) == 1
    assert "sid" in refs[0]["cookie_names"]
    assert "secret-jwt-1234567890" not in json.dumps(refs)

    # Verify compatibility with Phase 1 SchemathesisAdapter Session Vault loader
    injected = dict(load_session_auth_headers(vault_path, account="account_a"))
    assert injected["Authorization"] == "Bearer secret-jwt-1234567890"
    assert "sid=cookie-val" in injected["Cookie"]


def test_proxy_daemon_rejects_non_loopback_bind(tmp_path: Path) -> None:
    allowlist = Allowlist(mission_id="m-bind", hosts=["127.0.0.1"])
    with pytest.raises(ValueError, match="loopback"):
        ProxyCaptureDaemon(
            mission_id="m-bind",
            mission_dir=tmp_path,
            allowlist=allowlist,
            host="0.0.0.0",
        )


@pytest.mark.skipif(resolve_mitmdump_binary() is None, reason="mitmdump not installed on host")
def test_live_mitmproxy_captures_in_scope_filters_out_of_scope_and_protects_vault(tmp_path: Path) -> None:
    srv_in, _t1, port_in = _start_test_server("127.0.0.1")
    srv_out, _t2, port_out = _start_test_server("127.0.0.2")

    mission_id = "m-live-proxy"
    allowlist = Allowlist(
        mission_id=mission_id,
        hosts=["127.0.0.1"],
        urls=[f"http://127.0.0.1:{port_in}"],
    )
    daemon = ProxyCaptureDaemon(
        mission_id=mission_id,
        mission_dir=tmp_path,
        allowlist=allowlist,
        default_account_label="account_a",
    )

    try:
        with daemon as proxy:
            st = proxy.status()
            assert st["running"] is True
            assert st["host"] == "127.0.0.1"
            assert st["port"] > 0

            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy.proxy_url, "https": proxy.proxy_url})
            )

            # 1. In-scope authenticated REST request (account_a)
            req1 = urllib.request.Request(
                f"http://127.0.0.1:{port_in}/api/v2/orders/48291",
                headers={
                    "Authorization": "Bearer super-secret-jwt-value-987654",
                    "Cookie": "session_id=raw-cookie-secret-abc",
                    "X-CSRF-Token": "csrf-secret-xyz",
                },
            )
            with opener.open(req1, timeout=10) as resp1:
                assert resp1.status == 200

            # 2. Switch live to account_b and send in-scope GraphQL POST
            proxy.set_account_label("account_b")
            gql_payload = json.dumps(
                {"operationName": "GetInvoice", "query": "query GetInvoice { invoice(id: 7) { total } }"}
            ).encode("utf-8")
            req2 = urllib.request.Request(
                f"http://127.0.0.1:{port_in}/graphql",
                data=gql_payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(req2, timeout=10) as resp2:
                assert resp2.status == 200

            # 3. Out-of-scope request (127.0.0.2) must be ignored completely
            req3 = urllib.request.Request(
                f"http://127.0.0.2:{port_out}/analytics/collect",
                headers={"Authorization": "Bearer out-of-scope-secret-000"},
            )
            with opener.open(req3, timeout=10) as resp3:
                assert resp3.status == 200

            # Wait briefly for SQLite commit from mitmdump subprocess
            store = MissionStore(tmp_path)
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and store.count_captured_traffic(mission_id) < 2:
                time.sleep(0.1)

            rows = store.list_captured_traffic(mission_id)
            assert len(rows) == 2

            # Verify out-of-scope host never landed in DB
            assert all("127.0.0.2" not in r["url"] for r in rows)

            rest_row = next(r for r in rows if r["method"] == "GET")
            assert rest_row["account_label"] == "account_a"
            assert rest_row["normalized_path"] == "/api/v2/orders/{int_id}"
            assert rest_row["response_status"] == 200
            assert rest_row["is_graphql"] is False

            gql_row = next(r for r in rows if r["method"] == "POST")
            assert gql_row["account_label"] == "account_b"
            assert gql_row["is_graphql"] is True
            assert gql_row["graphql_op_name"] == "GetInvoice"

            # Verify NO raw secrets leaked into SQLite rows or proxy logs
            serialized_rows = json.dumps(rows)
            for secret in (
                "super-secret-jwt-value-987654",
                "raw-cookie-secret-abc",
                "csrf-secret-xyz",
                "server-cookie-999",
                "resp-token-secret-1234567890",
                "out-of-scope-secret-000",
            ):
                assert secret not in serialized_rows

            if daemon.log_path.exists():
                log_text = daemon.log_path.read_text(encoding="utf-8", errors="replace")
                assert "super-secret-jwt-value-987654" not in log_text
                assert "raw-cookie-secret-abc" not in log_text

            # Verify 0600 Session Vault permissions & contents
            vault_path = tmp_path / "sessions.json"
            assert vault_path.exists()
            assert stat.S_IMODE(vault_path.stat().st_mode) == 0o600
            vault = json.loads(vault_path.read_text(encoding="utf-8"))
            acct_a = vault["accounts"]["account_a"]
            assert acct_a["headers"]["Authorization"] == "Bearer super-secret-jwt-value-987654"
            assert acct_a["cookies"]["session_id"] == "raw-cookie-secret-abc"
            assert acct_a["cookies"]["sid"] == "server-cookie-999"
            assert acct_a["csrf_tokens"]["X-CSRF-Token"] == "csrf-secret-xyz"
            assert "out-of-scope-secret-000" not in vault_path.read_text(encoding="utf-8")

            # Verify session_vault_refs table populated with metadata only
            refs = store.list_session_vault_refs(mission_id)
            assert len(refs) == 1
            assert refs[0]["account_label"] == "account_a"
            assert "session_id" in refs[0]["cookie_names"]
            assert "super-secret-jwt-value-987654" not in json.dumps(refs)

        # After context manager exit, mitmdump must be cleanly stopped
        assert daemon.status()["running"] is False
    finally:
        srv_in.shutdown()
        srv_in.server_close()
        srv_out.shutdown()
        srv_out.server_close()
