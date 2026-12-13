"""Unit and integration tests for TASK-06: Managed HexStrike AI Loopback Bridge."""

from __future__ import annotations

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from harness.adapters.hexstrike import HexStrikeAdapter
from harness.adapters.registry import AdapterRegistry
from harness.models import Allowlist
from harness.policy.audit import AuditLogger
from harness.policy.scope_guard import ScopeGuard
from harness.tools.hexstrikectl import (
    CURATED_TOOLS,
    HexStrikeController,
    build_allowlist_for_target,
    enforce_scope_for_payload,
    main as hexstrikectl_main,
    normalize_hexstrike_response,
    resolve_tool_spec,
)


def _make_scope_guard(tmp_path: Path, target: str = "http://127.0.0.1:18082", *, allow_intrusive: bool = False) -> ScopeGuard:
    allowlist = build_allowlist_for_target(target, allow_intrusive=allow_intrusive)
    return ScopeGuard(allowlist, AuditLogger(tmp_path / "audit.jsonl"))


class _MockHexStrikeServer:
    """Minimal loopback HTTP server mimicking HexStrike API endpoints and recording requests."""

    def __init__(self) -> None:
        self.requests_seen: list[tuple[str, str, dict[str, Any]]] = []
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/health"):
                    parent.requests_seen.append(("GET", self.path, {}))
                    body = json.dumps(
                        {
                            "status": "healthy",
                            "tools_status": {"httpx": True, "nuclei": True, "nmap": True},
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else "{}"
                payload = json.loads(raw) if raw.strip() else {}
                parent.requests_seen.append(("POST", self.path, payload))

                if self.path == "/api/intelligence/analyze-target":
                    resp = {
                        "success": True,
                        "target_profile": {
                            "target": payload.get("target"),
                            "target_type": "web_application",
                            "risk_level": "medium",
                            "technologies": ["nodejs", "express"],
                        },
                        "recommendations": ["Inspect GraphQL endpoint", "Test JWT algorithm handling"],
                    }
                elif self.path == "/api/tools/graphql_scanner":
                    resp = {
                        "endpoint": payload.get("endpoint"),
                        "tests_performed": ["introspection"],
                        "vulnerabilities": [
                            {
                                "type": "GraphQL Introspection Enabled",
                                "severity": "MEDIUM",
                                "description": "Full schema introspection is enabled without authentication.",
                                "endpoint": payload.get("endpoint"),
                            }
                        ],
                        "recommendations": ["Disable introspection in production"],
                    }
                elif self.path == "/api/tools/dalfox":
                    resp = {
                        "success": True,
                        "stdout": "[POC][GET] http://127.0.0.1:18082/search?q=test",
                    }
                else:
                    resp = {"success": True, "echo": payload}

                body = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "_MockHexStrikeServer":
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self._server.shutdown()
        self._server.server_close()


def test_registry_registers_hexstrike_adapter_and_aliases() -> None:
    registry = AdapterRegistry(auto_discover=False)
    for alias in ("hexstrike_ai", "hexstrike_mcp", "hexstrike-ai", "hexstrikectl", "hexstrike"):
        adapter = registry.get(alias)
        assert isinstance(adapter, HexStrikeAdapter), f"Alias {alias} did not resolve to HexStrikeAdapter"


def test_adapter_build_command_and_shorthand_normalization(tmp_path: Path) -> None:
    adapter = HexStrikeAdapter()

    # Shorthand curated tool name auto-expands to `invoke <tool> <json> --scope-target <target>`
    cmd, env = adapter.build_command(
        "http://127.0.0.1:18082",
        ["analyze_target", "--bogus-llm-flag", "ignored"],
        tools_root=tmp_path,
    )
    assert cmd[:4] == [sys.executable, "-m", "harness.tools.hexstrikectl", "invoke"]
    assert cmd[4] == "analyze_target"
    assert json.loads(cmd[5]) == {"target": "http://127.0.0.1:18082"}
    assert "--scope-target" in cmd
    assert "http://127.0.0.1:18082" in cmd
    assert "--bogus-llm-flag" not in cmd
    assert env["BH_HEXSTRIKE_DIR"] == str(tmp_path / "src" / "hexstrike-ai")

    # Explicit subcommand `list-tools` is preserved without injecting invoke
    cmd_list, _ = adapter.build_command(
        "http://127.0.0.1:18082",
        ["list-tools", "--category", "api"],
        tools_root=tmp_path,
    )
    assert cmd_list[3:] == ["list-tools", "--category", "api"]


def test_adapter_binary_available_rejects_missing_or_broken_venv(tmp_path: Path) -> None:
    adapter = HexStrikeAdapter()
    assert adapter.binary_available(tools_root=tmp_path) is False

    # Create a fake hexstrike_server.py with a broken python stub (exit 1)
    hdir = tmp_path / "src" / "hexstrike-ai"
    venv_bin = hdir / ".venv" / "bin"
    venv_bin.mkdir(parents=True)
    (hdir / "hexstrike_server.py").write_text("raise ImportError('no flask')\n", encoding="utf-8")
    fake_py = venv_bin / "python"
    fake_py.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    fake_py.chmod(0o755)
    assert adapter.binary_available(tools_root=tmp_path) is False


def test_scope_guard_blocks_out_of_scope_and_dangerous_calls_before_http(tmp_path: Path) -> None:
    guard = _make_scope_guard(tmp_path, "http://127.0.0.1:18082", allow_intrusive=False)
    with _MockHexStrikeServer() as srv:
        ctrl = HexStrikeController(state_dir=tmp_path / "state", base_url_override=srv.base_url)

        # 1. Out-of-scope target blocked before any HTTP call
        res_oos = ctrl.invoke(
            "analyze_target",
            {"target": "https://evil.example.com"},
            scope_guard=guard,
        )
        assert res_oos["ok"] is False
        assert res_oos["blocked_by_scope"] is True
        assert srv.requests_seen == []

        # 2. Embedded out-of-scope URL inside additional_args blocked
        res_embedded = ctrl.invoke(
            "httpx",
            {"target": "http://127.0.0.1:18082", "additional_args": "-u https://attacker.example.org/hook"},
            scope_guard=guard,
        )
        assert res_embedded["ok"] is False
        assert res_embedded["blocked_by_scope"] is True
        assert srv.requests_seen == []

        # 3. Destructive CLI pattern blocked
        res_dest = ctrl.invoke(
            "nuclei",
            {"target": "http://127.0.0.1:18082", "additional_args": "--os-shell"},
            scope_guard=guard,
        )
        assert res_dest["ok"] is False
        assert res_dest["blocked_by_scope"] is True
        assert srv.requests_seen == []

        # 4. Uncurated dangerous tool rejected by allowlist
        res_allow = ctrl.invoke(
            "command",
            {"command": "id"},
            scope_guard=guard,
        )
        assert res_allow["ok"] is False
        assert res_allow["blocked_by_allowlist"] is True
        assert srv.requests_seen == []

        # 5. Intrusive tool blocked when allow_intrusive=False
        res_intrusive = ctrl.invoke(
            "dalfox",
            {"url": "http://127.0.0.1:18082/search?q=1"},
            scope_guard=guard,
        )
        assert res_intrusive["ok"] is False
        assert res_intrusive["blocked_by_scope"] is True
        assert srv.requests_seen == []


def test_invoke_and_output_normalization_with_mock_server(tmp_path: Path) -> None:
    guard = _make_scope_guard(tmp_path, "http://127.0.0.1:18082", allow_intrusive=True)
    with _MockHexStrikeServer() as srv:
        ctrl = HexStrikeController(state_dir=tmp_path / "state", base_url_override=srv.base_url)

        # Advisory intelligence endpoint preserves rich signals for orchestrator reasoning
        res_profile = ctrl.invoke(
            "analyze_target",
            {"target": "http://127.0.0.1:18082"},
            scope_guard=guard,
        )
        assert res_profile["ok"] is True
        assert res_profile["signals"]["hexstrike_target_profile"]["target_type"] == "web_application"
        assert "Inspect GraphQL endpoint" in res_profile["signals"]["hexstrike_recommendations"]
        assert res_profile["signals"]["scope_validated_targets"] == ["127.0.0.1"]

        # Vulnerability-emitting endpoint populates candidate_findings + preserves recommendations
        res_gql = ctrl.invoke(
            "graphql_scanner",
            {"endpoint": "http://127.0.0.1:18082/graphql"},
            scope_guard=guard,
        )
        assert res_gql["ok"] is True
        assert len(res_gql["candidate_findings"]) == 1
        finding = res_gql["candidate_findings"][0]
        assert finding["title"] == "GraphQL Introspection Enabled"
        assert finding["severity"] == "medium"
        assert finding["source"] == "hexstrike_ai"
        assert finding["asset"] == "http://127.0.0.1:18082/graphql"
        assert res_gql["signals"]["hexstrike_recommendations"] == ["Disable introspection in production"]

        # Verify adapter.parse_output ingests the normalized JSON cleanly
        adapter = HexStrikeAdapter()
        parsed = adapter.parse_output(
            target="http://127.0.0.1:18082",
            args=["invoke", "graphql_scanner"],
            stdout=json.dumps(res_gql),
            stderr="",
            exit_code=0,
            duration_s=0.1,
        )
        assert len(parsed.candidate_findings) == 1
        assert parsed.signals["hexstrike_tool"] == "graphql_scanner"


def test_resource_guard_ram_gate_blocks_startup_in_orange_state(tmp_path: Path) -> None:
    hdir = tmp_path / "hexstrike-ai"
    (hdir / ".venv" / "bin").mkdir(parents=True)
    (hdir / "hexstrike_server.py").write_text("# stub\n", encoding="utf-8")
    (hdir / ".venv" / "bin" / "python").write_text("#!/bin/sh\n", encoding="utf-8")

    # Simulate critically low available RAM (1.0 GiB available, 99.0% used -> ORANGE)
    ctrl = HexStrikeController(
        state_dir=tmp_path / "state",
        hexstrike_dir=hdir,
        python_bin=hdir / ".venv" / "bin" / "python",
        memory_reader=lambda: (128.0, 1.0, 99.0),
    )
    res = ctrl.ensure_running()
    assert res["ok"] is False
    assert res["blocked_by_resources"] is True
    assert not (tmp_path / "state" / "daemon.json").exists()


def test_managed_loopback_lifecycle_startup_reuse_and_clean_stop(tmp_path: Path) -> None:
    """Spawn a real loopback Flask server via HexStrikeController, verify reuse, and stop cleanly."""
    hexstrike_py = Path("~/.tools/src/hexstrike-ai/.venv/bin/python").expanduser()
    if hexstrike_py.exists():
        runner_py = hexstrike_py
    else:
        pytest.importorskip("flask")
        pytest.importorskip("werkzeug")
        runner_py = Path(sys.executable)

    fake_dir = tmp_path / "fake-hexstrike"
    fake_dir.mkdir()
    (fake_dir / "hexstrike_server.py").write_text(
        "from flask import Flask, jsonify, request\n"
        "app = Flask(__name__)\n"
        "@app.route('/health', methods=['GET'])\n"
        "def health():\n"
        "    return jsonify({'status': 'healthy', 'tools_status': {'httpx': True}})\n"
        "@app.route('/api/intelligence/analyze-target', methods=['POST'])\n"
        "def analyze():\n"
        "    data = request.get_json() or {}\n"
        "    return jsonify({'success': True, 'target_profile': {'target': data.get('target')}})\n",
        encoding="utf-8",
    )

    ctrl = HexStrikeController(
        state_dir=tmp_path / "state",
        hexstrike_dir=fake_dir,
        python_bin=runner_py,
        idle_timeout_s=60,
        memory_reader=lambda: (128.0, 64.0, 50.0),
    )
    try:
        # Initially idle
        h0 = ctrl.health(start=False)
        assert h0["ok"] is True
        assert h0["running"] is False

        # Start on demand strictly on 127.0.0.1
        s1 = ctrl.ensure_running()
        assert s1["ok"] is True
        assert s1["running"] is True
        assert s1["host"] == "127.0.0.1"
        assert s1["base_url"].startswith("http://127.0.0.1:")
        pid1 = s1["pid"]

        # Second call reuses the same PID
        s2 = ctrl.ensure_running()
        assert s2["ok"] is True
        assert s2["reused"] is True
        assert s2["pid"] == pid1

        # Scoped invoke works against live loopback server
        guard = _make_scope_guard(tmp_path, "http://127.0.0.1:18082")
        inv = ctrl.invoke("analyze_target", {"target": "http://127.0.0.1:18082"}, scope_guard=guard)
        assert inv["ok"] is True
        assert inv["signals"]["hexstrike_target_profile"]["target"] == "http://127.0.0.1:18082"

        # Clean stop terminates process and clears daemon.json
        stopped = ctrl.stop()
        assert stopped["ok"] is True
        assert stopped["stopped"] is True
        assert not (tmp_path / "state" / "daemon.json").exists()
    finally:
        ctrl.stop()


def test_cli_list_tools_offline(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    rc = hexstrikectl_main(["list-tools", "--state-dir", str(tmp_path / "state"), "--category", "api"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    names = {t["name"] for t in out["tools"]}
    assert {"graphql_scanner", "jwt_analyzer", "api_schema_analyzer", "api_fuzzer"} <= names
    assert resolve_tool_spec("graphql-scanner") is CURATED_TOOLS["graphql_scanner"]
