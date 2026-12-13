"""Tests for TASK-07 Phase 1 first-class tool adapters:

- JwtToolAdapter (harness/adapters/jwt_adapter.py)
- SchemathesisAdapter (harness/adapters/schemathesis_adapter.py)
- WhiteboxAuditAdapter (harness/adapters/whitebox_audit.py)
- AdapterRegistry, ScopeGuard, and attack_catalog wiring
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from harness.adapters.code_and_host import SemgrepAdapter
from harness.adapters.jwt_adapter import (
    JwtToolAdapter,
    decode_jwt_parts,
    load_jwt_from_session,
)
from harness.adapters.registry import AdapterRegistry
from harness.adapters.schemathesis_adapter import (
    SchemathesisAdapter,
    load_session_auth_headers,
)
from harness.adapters.whitebox_audit import (
    WhiteboxAuditAdapter,
    deduplicate_whitebox_findings,
    parse_semgrep_json,
    parse_vulnhuntr_output,
    run_whitebox_audit,
)
from harness.core.attack_catalog import TOOL_SPECS
from harness.policy.scope_guard import LOCAL_ONLY_TOOLS


def _make_jwt(header: dict, payload: dict, sig: str = "dummysig") -> str:
    def _enc(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{_enc(header)}.{_enc(payload)}.{sig}"


# ---------------------------------------------------------------------------
# Registry, ScopeGuard & Attack Catalog wiring
# ---------------------------------------------------------------------------


def test_registry_and_catalog_wire_all_three_adapters():
    reg = AdapterRegistry(auto_discover=False)

    assert isinstance(reg.get("jwt_tool"), JwtToolAdapter)
    assert isinstance(reg.get("jwt"), JwtToolAdapter)
    assert isinstance(reg.get("schemathesis"), SchemathesisAdapter)
    assert isinstance(reg.get("openapi_fuzz"), SchemathesisAdapter)
    assert isinstance(reg.get("whitebox_audit"), WhiteboxAuditAdapter)
    assert isinstance(reg.get("vulnhuntr"), WhiteboxAuditAdapter)
    assert isinstance(reg.get("sast_callgraph"), WhiteboxAuditAdapter)
    # Semgrep remains independently registered for fast pure-SAST runs.
    assert isinstance(reg.get("semgrep"), SemgrepAdapter)

    assert "whitebox_audit" in LOCAL_ONLY_TOOLS
    assert "vulnhuntr" in LOCAL_ONLY_TOOLS

    by_tool = {spec["tool"]: spec for spec in TOOL_SPECS}
    assert "whitebox_audit" in by_tool["vulnhuntr"].get("aliases", [])
    assert "openapi_fuzz" in by_tool["schemathesis"].get("aliases", [])
    assert "jwt" in by_tool["jwt_tool"].get("aliases", [])


# ---------------------------------------------------------------------------
# JwtToolAdapter
# ---------------------------------------------------------------------------


def test_jwt_adapter_command_building_and_session_extraction(tmp_path: Path):
    adapter = JwtToolAdapter()
    tok = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "42", "role": "user"})
    session_file = tmp_path / "sessions.json"
    session_file.write_text(
        json.dumps(
            {
                "accounts": {
                    "account_a": {
                        "headers": {"Authorization": f"Bearer {tok}"},
                        "cookies": {"sid": "abc"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    assert load_jwt_from_session(session_file, account="account_a") == tok

    cmd, _env = adapter.build_command(
        "http://127.0.0.1:18082/rest/user/whoami",
        ["--session-file", str(session_file), "--account", "account_a", "--mode", "at"],
    )
    assert tok in cmd
    assert "-t" in cmd and "http://127.0.0.1:18082/rest/user/whoami" in cmd
    assert "-M" in cmd and "at" in cmd
    assert "-np" in cmd
    assert "-rt" in cmd and "5" in cmd
    assert any(c.startswith("Authorization: Bearer ") for c in cmd)

    stealth = adapter.to_stealth_args(["-M", "at", "-rt", "10"])
    assert stealth[-2:] == ["-rt", "1"]


def test_jwt_adapter_output_parsing_findings_and_modified_tokens():
    adapter = JwtToolAdapter()
    orig = _make_jwt({"alg": "none", "typ": "JWT", "kid": "../../etc/passwd", "jku": "http://127.0.0.1/jwks.json"}, {"sub": "1", "admin": False})
    forged = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "1", "admin": True}, sig="")

    hdr, payload, sig = decode_jwt_parts(orig)
    assert hdr["alg"] == "none"
    assert payload["admin"] is False
    assert sig == "dummysig"

    fake_stdout = (
        "\x1b[32m[+] supersecret is the CORRECT key!\x1b[0m\n"
        f"[+] Response Code: 200 OK - EXPLOIT accepted tampered token: {forged}\n"
    )
    res = adapter.parse_output(
        target="http://127.0.0.1:18082/api/me",
        args=[orig, "-M", "at"],
        exit_code=0,
        duration_s=1.2,
        stdout=fake_stdout,
        stderr="",
    )

    assert res.error_kind == ""
    vtypes = {f["verifier_type"] for f in res.candidate_findings}
    assert "jwt_config_audit" in vtypes
    assert "jwt_weak_secret" in vtypes
    assert "jwt_auth_bypass" in vtypes
    # Secret value itself must not be leaked into proof_summary.
    for f in res.candidate_findings:
        assert "supersecret" not in f["proof_summary"]
    assert forged in res.signals["modified_tokens"]
    assert res.signals["jwt_alg"] == "none"
    assert any("kid" in note for note in res.signals["audit_notes"])


def test_jwt_adapter_live_decode_smoke():
    adapter = JwtToolAdapter()
    if not adapter.binary_available():
        pytest.skip("jwt_tool is not installed/ready on this host")

    tok = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "smoke-test", "role": "guest"})
    cmd, env = adapter.build_command(tok, [])
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, env=env, check=False)
    res = adapter.parse_output(
        target=tok,
        args=[],
        exit_code=proc.returncode,
        duration_s=0.5,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )
    assert res.error_kind == ""
    assert "Decoded Token Values:" in res.raw_stdout
    assert res.signals["jwt_detected"] is True
    assert res.signals["jwt_alg"] == "HS256"
    assert "role" in res.signals["jwt_payload_keys"]


# ---------------------------------------------------------------------------
# SchemathesisAdapter
# ---------------------------------------------------------------------------


def test_schemathesis_session_auth_injection_and_command_building(tmp_path: Path):
    adapter = SchemathesisAdapter()
    schema_file = tmp_path / "captured_openapi.json"
    schema_file.write_text(json.dumps({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {}}), encoding="utf-8")

    session_file = tmp_path / "sessions.json"
    session_file.write_text(
        json.dumps(
            {
                "accounts": {
                    "account_a": {
                        "bearer_token": "tok-abc-123",
                        "cookies": {"session_id": "s1", "csrf": "c1"},
                        "headers": {"X-Tenant-Id": "org-7"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    loaded = dict(load_session_auth_headers(session_file, account="account_a"))
    assert loaded["Authorization"] == "Bearer tok-abc-123"
    assert "session_id=s1" in loaded["Cookie"]
    assert loaded["X-Tenant-Id"] == "org-7"

    cmd, _env = adapter.build_command(
        "http://127.0.0.1:18888",
        [
            "--schema-file",
            str(schema_file),
            "--session-file",
            str(session_file),
            "--account",
            "account_a",
            "--rps",
            "3",
            "-H",
            "X-Tenant-Id: override-9",
        ],
    )
    assert cmd[1] == "run"
    assert str(schema_file) in cmd
    assert "--url" in cmd and "http://127.0.0.1:18888" in cmd
    assert "--rate-limit" in cmd and "3/s" in cmd
    assert "Authorization: Bearer tok-abc-123" in cmd
    assert "X-Tenant-Id: override-9" in cmd
    assert "X-Tenant-Id: org-7" not in cmd
    assert any(tok.startswith("Cookie: ") for tok in cmd)
    assert "--no-color" in cmd

    stealth = adapter.to_stealth_args(["--rate-limit", "10/s", "-w", "4", "-n", "50"])
    assert "--rate-limit" in stealth and "1/s" in stealth
    assert "-w" in stealth and "1" in stealth


def test_schemathesis_json_and_text_output_parsing(tmp_path: Path):
    adapter = SchemathesisAdapter()
    report_path = tmp_path / "st_report.json"
    report_path.write_text(
        json.dumps(
            {
                "results": [
                    {
                        "operation": "GET /api/v2/orders/{id}",
                        "checks": [
                            {
                                "name": "object_level_authorization",
                                "status": "failure",
                                "message": "Account B accessed Account A order object (HTTP 200)",
                                "status_code": 200,
                            },
                            {
                                "name": "not_a_server_error",
                                "status": "failure",
                                "message": "Received 500 Internal Server Error on malformed UUID",
                                "status_code": 500,
                            },
                            {
                                "name": "response_schema_conformance",
                                "status": "failure",
                                "message": "Extra undocumented property 'debug'",
                                "status_code": 200,
                            },
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    res = adapter.parse_output(
        target="http://127.0.0.1:18888/openapi.json",
        args=["--report-json-path", str(report_path), "--session-file", "/tmp/s.json"],
        exit_code=1,  # Schemathesis exits 1 on API defects
        duration_s=4.2,
        stdout="",
        stderr="",
    )
    assert res.error_kind == ""
    assert res.signals["parsed_from_json"] is True
    assert res.signals["auth_headers_injected"] is True
    assert len(res.candidate_findings) == 2
    assert res.candidate_findings[0]["severity"] == "HIGH"
    assert res.candidate_findings[0]["cve_cwe"] == "CWE-639"
    assert res.candidate_findings[1]["severity"] == "MEDIUM"
    assert res.signals["anomalies_count"] == 1

    # Text fallback parser
    text_out = (
        "GET /api/users/{id} ... FAILED\n"
        "1. ignored_auth - FAILED: Endpoint returned 200 without credentials\n"
        "2. Server error: Received a response with 500 status code\n"
    )
    res_txt = adapter.parse_output(
        target="http://127.0.0.1:18888",
        args=[],
        exit_code=1,
        duration_s=2.0,
        stdout=text_out,
        stderr="",
    )
    assert res_txt.error_kind == ""
    assert len(res_txt.candidate_findings) == 2
    assert {f["check_name"] for f in res_txt.candidate_findings} == {"ignored_auth", "not_a_server_error"}


# ---------------------------------------------------------------------------
# WhiteboxAuditAdapter (Vulnhuntr + Semgrep)
# ---------------------------------------------------------------------------


def test_whitebox_audit_command_building_routes_to_local_llama_swap(tmp_path: Path):
    adapter = WhiteboxAuditAdapter()
    src_dir = tmp_path / "src"
    src_dir.mkdir()

    cmd, env = adapter.build_command(
        str(src_dir),
        ["--mode", "both", "-a", "app/routes.py", "--config", "p/python"],
        env_overrides={
            "OPENAI_API_BASE": "http://127.0.0.1:8080/v1",
            "OPENAI_API_KEY": "local-key",
            "HARNESS_LLM_MODEL": "qwen3.8-flash-next-uncensored-2",
        },
    )
    assert cmd[:3] == [sys.executable, "-m", "harness.adapters.whitebox_audit"]
    assert str(src_dir) in cmd
    assert "--analyze" in cmd and "app/routes.py" in cmd
    assert env["OPENAI_BASE_URL"] == "http://127.0.0.1:8080/v1"
    assert env["OPENAI_MODEL"] == "qwen3.8-flash-next-uncensored-2"
    assert env["OPENAI_API_KEY"] == "local-key"


def test_whitebox_audit_parsing_and_cross_engine_deduplication(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()

    semgrep_stdout = json.dumps(
        {
            "results": [
                {
                    "check_id": "python.lang.security.audit.formatted-sql-query",
                    "path": str(root / "app" / "db.py"),
                    "start": {"line": 42},
                    "extra": {
                        "severity": "ERROR",
                        "message": "Detected SQL query formatted with user input",
                        "metadata": {"cwe": ["CWE-89: SQL Injection"]},
                    },
                },
                {
                    "check_id": "python.flask.security.audit.debug-enabled",
                    "path": str(root / "app" / "main.py"),
                    "start": {"line": 12},
                    "extra": {"severity": "WARNING", "message": "Flask debug mode enabled"},
                },
            ]
        }
    )

    vulnhuntr_stdout = """
Analyzing app/db.py
----------------------------------------

scratchpad:
  1. Tracing user_id into raw SQL query at line 43.
----------------------------------------

analysis:
  Unsanitized user_id flows into cursor.execute() at line 43 causing SQL injection.
----------------------------------------

vulnerability_types:
  - SQLI
----------------------------------------

confidence_score:
  8
----------------------------------------

Analyzing app/utils.py
----------------------------------------

analysis:
  Possible path handling at line 19, needs runtime verification.
----------------------------------------

vulnerability_types:
  - LFI
----------------------------------------

confidence_score:
  3
----------------------------------------
"""

    sg_items = parse_semgrep_json(semgrep_stdout, root)
    vh_cands, vh_leads = parse_vulnhuntr_output(vulnhuntr_stdout, root)

    assert len(sg_items) == 2
    assert len(vh_cands) == 1
    assert len(vh_leads) == 1  # Low confidence (3/10) preserved as advisory lead

    deduped = deduplicate_whitebox_findings([*sg_items, *vh_cands])
    assert len(deduped) == 2

    top = deduped[0]
    assert top["corroborated"] is True
    assert set(top["sources"]) == {"semgrep", "vulnhuntr"}
    assert top["affected_asset"] == "app/db.py:42"
    assert top["cve_cwe"] == "CWE-89"
    assert top["confidence"] == 10
    assert "shannon" in top["recommended_next_tools"]


def test_whitebox_audit_skips_vulnhuntr_gracefully_on_non_python_repo(tmp_path: Path):
    src_dir = tmp_path / "frontend_src"
    src_dir.mkdir()
    (src_dir / "App.js").write_text("export const x = 1;\n", encoding="utf-8")

    with patch("harness.adapters.whitebox_audit.resolve_semgrep_binary", return_value=None):
        result = run_whitebox_audit(src_dir, mode="both")
    assert result["signals"]["vulnhuntr_skipped_reason"] == "no_python_files"
    assert "semgrep" in result["signals"]["engine_errors"]


def test_whitebox_audit_live_semgrep_smoke(tmp_path: Path):
    adapter = WhiteboxAuditAdapter()
    if not adapter.binary_available():
        pytest.skip("Neither semgrep nor vulnhuntr is ready on this host")

    src_dir = tmp_path / "mini_app"
    src_dir.mkdir()
    (src_dir / "vuln.py").write_text(
        "import subprocess\n\ndef run_cmd(user_input):\n    return subprocess.check_output(user_input, shell=True)\n",
        encoding="utf-8",
    )

    cmd, env = adapter.build_command(str(src_dir), ["--mode", "semgrep-only", "--config", "p/python"])
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=env, check=False)
    res = adapter.parse_output(
        target=str(src_dir),
        args=["--mode", "semgrep-only"],
        exit_code=proc.returncode,
        duration_s=1.0,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )
    assert proc.returncode == 0
    assert "semgrep" in res.signals.get("engines_run", [])
