"""Tests for Shannon white-box control plane (shannonctl), ShannonAdapter, verifier, and onboarding."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from harness.adapters.registry import AdapterRegistry
from harness.adapters.shannon import ShannonAdapter
from harness.core.host_doctor import HostDiagnosis
from harness.core.onboarding import OnboardingOrchestrator
from harness.core.verifiers import DeterministicVerifier
from harness.models import FindingTier, StructuredToolResult
from harness.tools import shannonctl


def _run_ctl(argv: list[str], env: dict[str, str] | None = None) -> dict:
    full_env = dict(os.environ)
    full_env["BH_SHANNON_REQUIRE_DOCKER"] = "0"
    full_env["BH_SHANNON_SKIP_RESOURCE_GUARD"] = "1"
    if env:
        full_env.update(env)
    proc = subprocess.run(
        [sys.executable, "-m", "harness.tools.shannonctl", *argv],
        capture_output=True,
        text=True,
        env=full_env,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr} stdout={proc.stdout}"
    return json.loads(proc.stdout)


def _make_fake_shannon(tmp_path: Path, *, sleep_s: float = 0.0, write_reports: bool = True) -> Path:
    """Create an executable fake Shannon CLI that records argv/env and writes report.json + report.sarif."""
    shannon_dir = tmp_path / "fake_shannon"
    shannon_dir.mkdir(parents=True, exist_ok=True)
    bin_path = shannon_dir / "shannon"
    script = f"""#!{sys.executable}
import json, os, sys, time
from pathlib import Path

args = sys.argv[1:]
if "--help" in args or "--version" in args or "version" in args:
    print("shannon fake 3.7.0")
    raise SystemExit(0)

if args and args[0] == "stop":
    print("stopped")
    raise SystemExit(0)

if args and args[0] == "start":
    out_dir = None
    models_cfg = None
    cfg_file = None
    for i, a in enumerate(args):
        if a == "--output" and i + 1 < len(args):
            out_dir = Path(args[i + 1])
        elif a == "--models-config" and i + 1 < len(args):
            models_cfg = args[i + 1]
        elif a == "--config" and i + 1 < len(args):
            cfg_file = args[i + 1]
    if "--validate-model" in args:
        print("model validated:", os.environ.get("SHANNON_AI_MODEL"))
        raise SystemExit(0)
    if {sleep_s!r} > 0:
        time.sleep({sleep_s!r})
    if out_dir and {write_reports!r}:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "meta_debug.json").write_text(json.dumps({{
            "argv": args,
            "model": os.environ.get("SHANNON_AI_MODEL"),
            "api_key": os.environ.get("SHANNON_AI_API_KEY"),
            "max_concurrency": os.environ.get("SHANNON_MAX_CONCURRENCY"),
            "models_cfg": models_cfg,
            "cfg_file": cfg_file,
        }}))
        report_json = {{
            "mode": "exploits",
            "executiveSummary": "White-box scan found one exploitable SQLi and one auth-blocked IDOR lead.",
            "coverage": {{"status": "complete", "limitations": []}},
            "findings": [
                {{
                    "id": "INJ-01",
                    "title": "SQL Injection in /api/orders lookup",
                    "category": "Injection",
                    "severity": "Critical",
                    "status": "exploited",
                    "owaspCategory": "A05:2025",
                    "summary": {{
                        "vulnerableLocation": "http://host.docker.internal:18082/api/orders",
                        "overview": "Unsanitized order_id parameter is concatenated directly into SQL WHERE clause.",
                        "impact": "Full database read of users table and version string confirmed live."
                    }},
                    "exploitationSteps": [
                        {{
                            "number": 1,
                            "title": "Extract DB version",
                            "items": [
                                {{"kind": "prose", "text": "Send UNION payload to /api/orders"}},
                                {{"kind": "code", "block": {{"language": "bash", "content": "curl -s 'http://host.docker.internal:18082/api/orders?id=1%20UNION%20SELECT%20sqlite_version()'"}}}}
                            ]
                        }}
                    ],
                    "proofOfImpact": [
                        {{"kind": "prose", "text": "Response returned SQLite 3.45.1 and admin row."}}
                    ],
                    "remediation": "Use parameterized SQL queries."
                }},
                {{
                    "id": "AUTHZ-02",
                    "title": "Potential BOLA on /api/invoices/{{id}}",
                    "category": "Authorization",
                    "severity": "High",
                    "status": "blocked_by_constraints",
                    "confidence": "medium",
                    "file_path": "routes/invoices.py",
                    "line": 44,
                    "sink": "Invoice.query.get(invoice_id)",
                    "summary": {{
                        "vulnerableLocation": "/api/invoices/{{id}}",
                        "overview": "Missing ownership check in routes/invoices.py:44; requires second tenant account to exploit.",
                        "impact": "Cross-tenant invoice disclosure if authenticated as a second user."
                    }},
                    "remediation": "Check invoice.owner_id == current_user.id."
                }},
                {{
                    "id": "OOS-03",
                    "title": "Out-of-scope third-party widget issue",
                    "category": "XSS",
                    "severity": "High",
                    "status": "exploited",
                    "summary": {{
                        "vulnerableLocation": "https://evil-thirdparty.example/widget",
                        "overview": "Reflected XSS on out-of-scope domain should be filtered out.",
                        "impact": "Out of scope."
                    }},
                    "exploitationSteps": [
                        {{"number": 1, "items": [{{"kind": "code", "block": {{"language": "bash", "content": "curl -s https://evil-thirdparty.example/widget?x=1"}}}}]}}
                    ]
                }}
            ]
        }}
        (out_dir / "report.json").write_text(json.dumps(report_json, indent=2))
        report_sarif = {{
            "version": "2.1.0",
            "runs": [{{
                "results": [{{
                    "ruleId": "shannon/injection",
                    "level": "error",
                    "properties": {{"title": "SQL Injection in /api/orders lookup"}},
                    "message": {{"text": "SQL Injection in /api/orders lookup via concatenated order_id."}},
                    "locations": [{{
                        "physicalLocation": {{
                            "artifactLocation": {{"uri": "routes/orders.py"}},
                            "region": {{"startLine": 88}}
                        }}
                    }}]
                }}]
            }}]
        }}
        (out_dir / "report.sarif").write_text(json.dumps(report_sarif, indent=2))
    raise SystemExit(0)
"""
    bin_path.write_text(script, encoding="utf-8")
    bin_path.chmod(0o755)
    return bin_path


def test_shannonctl_full_lifecycle_and_report_parsing(tmp_path: Path) -> None:
    fake_bin = _make_fake_shannon(tmp_path)
    repo_dir = tmp_path / "app_src"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("print('vuln')\n", encoding="utf-8")

    auth_cfg = tmp_path / "auth.yaml"
    auth_cfg.write_text(
        "authentication:\n  login_type: form\n  credentials:\n    username: alice@test.local\n    password: SuperSecretPassword123!\n",
        encoding="utf-8",
    )
    mission_dir = tmp_path / "mission"
    target = "http://127.0.0.1:18082"

    # 1. Start detached scan
    started = _run_ctl(
        [
            "start",
            target,
            "--repo-path",
            str(repo_dir),
            "--auth-config",
            str(auth_cfg),
            "--mission-dir",
            str(mission_dir),
            "--shannon-bin",
            str(fake_bin),
            "--description",
            "Local test app",
            "--scope-in",
            "/api",
            "--scope-out",
            "/logout",
        ],
        env={
            "OPENAI_API_BASE": "http://127.0.0.1:8080/v1",
            "SHANNON_AI_MODEL": "qwen3.8-flash-next-uncensored-2",
        },
    )
    sig = started["signals"]
    assert sig["shannon_started"] is True
    assert sig["shannon_model"] == "llama-swap:qwen3.8-flash-next-uncensored-2"
    assert sig["container_target_url"] == "http://host.docker.internal:18082"
    # Auth secret must never leak into stdout JSON
    assert "SuperSecretPassword123!" not in json.dumps(started)

    # Wait briefly for fast fake launcher to finish
    for _ in range(30):
        st = _run_ctl(["status", target, "--mission-dir", str(mission_dir), "--shannon-bin", str(fake_bin)])
        if st["signals"]["shannon_status"] == "done":
            break
        time.sleep(0.1)
    assert st["signals"]["shannon_status"] == "done"

    # Verify generated models.json and 0600 shannon_config.yaml
    run_dirs = list((mission_dir / "shannon_state").glob("*/run-*"))
    assert len(run_dirs) == 1
    run_dir = run_dirs[0]
    models_data = json.loads((run_dir / "models.json").read_text(encoding="utf-8"))
    prov = models_data["providers"]["llama-swap"]
    assert prov["baseUrl"] == "http://host.docker.internal:8080/v1"
    assert prov["api"] == "openai-completions"
    assert prov["compat"]["supportsDeveloperRole"] is False
    assert prov["models"][0]["id"] == "qwen3.8-flash-next-uncensored-2"

    cfg_path = run_dir / "shannon_config.yaml"
    assert cfg_path.exists()
    assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600
    assert "SuperSecretPassword123!" not in (run_dir / "run.json").read_text(encoding="utf-8")

    # 2. Collect results
    collected = _run_ctl(["collect", target, "--mission-dir", str(mission_dir), "--shannon-bin", str(fake_bin)])
    cands = collected["candidate_findings"]
    assert len(cands) == 1
    cand = cands[0]
    assert cand["verifier_type"] == "shannon_exploit_verified"
    assert cand["severity"] == "CRITICAL"
    # Enriched with exact file_path & line from report.sarif
    assert cand["file_path"] == "routes/orders.py"
    assert cand["line"] == 88
    # Normalized host.docker.internal back to logical origin
    assert cand["affected_asset"] == "http://127.0.0.1:18082/api/orders"
    assert "curl -s" in cand["reproducible_command"]

    # Non-exploited blocked lead preserved for orchestrator interpretation (not promoted to Tier A)
    leads = collected["signals"]["shannon_analysis_leads"]
    assert len(leads) == 1
    assert leads[0]["id"] == "AUTHZ-02"
    assert leads[0]["status"] == "blocked_by_constraints"
    assert leads[0]["file_path"] == "routes/invoices.py"
    assert leads[0]["line"] == 44
    assert "White-box scan found" in collected["signals"]["shannon_executive_summary"]
    # Out-of-scope finding filtered out
    assert all("evil-thirdparty" not in json.dumps(x) for x in cands + leads)


def test_shannonctl_validate_model_and_stop(tmp_path: Path) -> None:
    fake_bin = _make_fake_shannon(tmp_path, sleep_s=10.0, write_reports=False)
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    state_dir = tmp_path / "state"
    target = "http://127.0.0.1:18082"

    # Synchronous --validate-model
    val = _run_ctl(
        [
            "start",
            target,
            "--repo-path",
            str(repo_dir),
            "--state-dir",
            str(state_dir),
            "--shannon-bin",
            str(fake_bin),
            "--validate-model",
        ]
    )
    assert val["signals"]["shannon_validate_model"] is True
    assert val["signals"]["shannon_model_valid"] is True

    # Start long-running scan, verify concurrent start returns already_running, then stop cleanly
    _run_ctl(["start", target, "--repo-path", str(repo_dir), "--state-dir", str(state_dir), "--shannon-bin", str(fake_bin)])
    dup = _run_ctl(["start", target, "--repo-path", str(repo_dir), "--state-dir", str(state_dir), "--shannon-bin", str(fake_bin)])
    assert dup["signals"].get("shannon_already_running") is True

    stopped = _run_ctl(["stop", target, "--state-dir", str(state_dir), "--shannon-bin", str(fake_bin)])
    assert stopped["signals"]["shannon_stopped"] is True
    assert stopped["signals"]["shannon_status"] == "stopped"


def test_shannonctl_graceful_degradation(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    target = "http://127.0.0.1:18082"

    # Missing binary
    res = _run_ctl(["start", target, "--repo-path", str(tmp_path), "--state-dir", str(state_dir), "--shannon-bin", str(tmp_path / "nope")])
    assert res["signals"]["shannon_skipped"] is True
    assert res["signals"]["reason"] == "shannon_binary_missing"

    # Missing repo-path
    fake_bin = _make_fake_shannon(tmp_path)
    res2 = _run_ctl(["start", target, "--state-dir", str(state_dir), "--shannon-bin", str(fake_bin)])
    assert res2["signals"]["shannon_skipped"] is True
    assert res2["signals"]["reason"] == "repo_path_missing"

    # ResourceGuard blocked
    with patch.object(shannonctl, "_check_resource_guard", return_value=(False, "ram_red")):
        args = shannonctl._build_parser().parse_args(
            ["start", target, "--repo-path", str(tmp_path), "--state-dir", str(state_dir), "--shannon-bin", str(fake_bin)]
        )
        # Capture emitted JSON
        import io
        from contextlib import redirect_stdout

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = shannonctl._cmd_start(args)
        assert rc == 0
        out = json.loads(buf.getvalue())
        assert out["signals"]["shannon_skipped"] is True
        assert out["signals"]["reason"] == "resource_guard_blocked"


def test_shannonctl_markdown_fallback_parsing(tmp_path: Path) -> None:
    run_dir = tmp_path / "run-md"
    run_dir.mkdir()
    md = run_dir / "Security-Assessment-Report.md"
    md.write_text(
        "# Security Assessment Report\n\n"
        "### INJ-VULN-01: SQL Injection in Coupon Endpoint\n\n"
        "- **Vulnerable location:** `/workshop/api/shop/apply_coupon` (`routes/coupon.py:31`)\n"
        "- **Overview:** Unsanitized coupon_code parameter allows UNION-based SQL injection against PostgreSQL.\n"
        "- **Impact:** Full extraction of user password hashes.\n"
        "- **Severity:** Critical\n\n"
        "```bash\n"
        "curl -s -X POST http://127.0.0.1:18888/workshop/api/shop/apply_coupon -d '{\"coupon_code\":\"' OR 1=1--\"}'\n"
        "```\n",
        encoding="utf-8",
    )
    cands, leads, _raw, _meta, endpoints, artifacts = shannonctl._collect_findings(
        {"run_id": "run-md", "workspace": "ws-md"},
        run_dir,
        "http://127.0.0.1:18888",
    )
    assert "report_md" in artifacts
    assert len(cands) == 1
    assert cands[0]["file_path"] == "routes/coupon.py"
    assert cands[0]["line"] == 31
    assert cands[0]["severity"] == "CRITICAL"
    assert endpoints == ["http://127.0.0.1:18888/workshop/api/shop/apply_coupon"]
    assert leads == []


def test_shannon_adapter_registry_and_command_building(tmp_path: Path) -> None:
    reg = AdapterRegistry(auto_discover=False)
    adapter = reg.get("shannon")
    assert isinstance(adapter, ShannonAdapter)
    assert reg.get("shannonctl") is adapter
    assert adapter.role_key == "shannon"
    assert adapter.is_heavy is True

    cmd, env = adapter.build_command(
        "http://127.0.0.1:18082",
        ["start", "--repo-path", str(tmp_path), "--bogus-flag", "xyz", "--pipeline-testing"],
        env_overrides={
            "HARNESS_LLM_MODEL": "qwen3.8-flash-next-uncensored-2",
            "OPENAI_API_BASE": "http://127.0.0.1:8080/v1",
            "OPENAI_API_KEY": "local-key",
        },
    )
    assert cmd[:4] == [sys.executable, "-m", "harness.tools.shannonctl", "start"]
    assert "--repo-path" in cmd
    assert "--pipeline-testing" in cmd
    assert "--bogus-flag" not in cmd
    assert env["SHANNON_AI_MODEL"] == "llama-swap:qwen3.8-flash-next-uncensored-2"
    assert env["SHANNON_AI_BASE_URL"] == "http://127.0.0.1:8080/v1"
    assert env["SHANNON_AI_API_KEY"] == "local-key"

    # Active binary availability probe rejects broken/empty checkout
    broken_root = tmp_path / "tools"
    broken_bin = broken_root / "src" / "shannon" / "shannon"
    broken_bin.parent.mkdir(parents=True)
    broken_bin.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    broken_bin.chmod(0o755)
    with patch.dict(os.environ, {"BH_SHANNON_BIN": ""}, clear=False):
        assert adapter.binary_available(tools_root=broken_root) is False


def test_deterministic_verifier_shannon_exploit_verified() -> None:
    verifier = DeterministicVerifier()
    res = StructuredToolResult(
        tool_name="shannon",
        target="http://127.0.0.1:18082",
        args=["collect", "http://127.0.0.1:18082"],
        exit_code=0,
        duration_s=0.4,
        artifact_path="/tmp/art.json",
        artifact_sha256="abc123",
    )
    good = {
        "verifier_type": "shannon_exploit_verified",
        "severity": "HIGH",
        "title": "SQLi in /api/orders",
        "cve_cwe": "CWE-89",
        "affected_asset": "http://127.0.0.1:18082/api/orders",
        "file_path": "routes/orders.py",
        "line": 88,
        "poc_reference": "curl -s 'http://127.0.0.1:18082/api/orders?id=1%20OR%201=1'",
        "proof_summary": "Unsanitized order_id allowed live UNION extraction of database version and admin records.",
        "shannon_run_id": "20261213-220000-1",
    }
    vf = verifier.verify_candidate(good, res)
    assert vf is not None
    assert vf.tier == FindingTier.TIER_A
    assert "routes/orders.py:88" in vf.root_cause

    # Missing PoC must be rejected
    bad = dict(good, poc_reference="short")
    assert verifier.verify_candidate(bad, res) is None

    # INFO severity must be rejected
    bad_sev = dict(good, severity="INFO")
    assert verifier.verify_candidate(bad_sev, res) is None


def test_onboarding_includes_shannon_step_when_missing(tmp_path: Path) -> None:
    orch = OnboardingOrchestrator(
        config_file=tmp_path / "config.yaml",
        state_file=tmp_path / "state.json",
        tools_root=tmp_path / ".tools",
    )
    diag = HostDiagnosis(
        diagnosed_at="2026-12-13T00:00:00Z",
        os_name="Linux",
        os_release="6.8",
        architecture="x86_64",
        cpu_count=8,
        ram_total_gb=64.0,
        ram_available_gb=48.0,
        disk_free_gb=200.0,
        docker_daemon_ready=True,
        kali_image_present=True,
        tools=[{"name": "shannon", "installed": False, "status": "BROKEN", "category": "sub_harness", "install_kind": "git"}],
    )
    steps, _warnings = orch._build_deterministic_steps(diag)
    ids = [s.id for s in steps]
    assert "install-shannon-subharness" in ids
