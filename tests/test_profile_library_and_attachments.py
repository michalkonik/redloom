"""Tests for ProfileLibrary (.md profiles + private Git repo sync), re-test API, and chat file attachments."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from harness.config import HarnessConfig
from harness.core.profile_library import ProfileLibrary, target_to_slug
from harness.core.resource_guard import MemorySnapshot
from harness.llm.router import LlamaSwapRouter
from harness.server.app import create_app


def _fake_mem() -> MemorySnapshot:
    return MemorySnapshot(total_gb=64.0, available_gb=32.0, used_pct=50.0)


def _mock_executor(cmd: list[str], _env: dict[str, str], _timeout: float):
    joined = " ".join(cmd)
    if "http_probe" in joined:
        payload = {
            "status_code": 200,
            "endpoints": ["https://app.example.test/api/v1/users", "https://app.example.test/login"],
            "params": ["user_id"],
            "assets": [
                {
                    "type": "web_endpoint",
                    "identifier": "https://app.example.test",
                    "ports": [{"port": 443, "proto": "tcp", "service": "https", "version": "nginx 1.25"}],
                    "tech_stack": ["nginx", "react", "fastapi"],
                }
            ],
            "candidate_findings": [],
            "signals": {"headers": {"server": "nginx"}},
        }
        return 0, json.dumps(payload), "", False
    if "nmap" in joined:
        return 0, "443/tcp open https nginx 1.25\n", "", False
    return 0, "{}", "", False


def test_profile_library_creation_increment_and_git_sync(tmp_path: Path) -> None:
    # Create a local bare git remote + clone to verify private GitHub repo sync end-to-end
    bare_remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "--bare", str(bare_remote)], check=True, capture_output=True)
    local_repo = tmp_path / "profiles-repo"
    subprocess.run(["git", "clone", str(bare_remote), str(local_repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(local_repo), "config", "user.email", "test@example.local"], check=True)
    subprocess.run(["git", "-C", str(local_repo), "config", "user.name", "tester"], check=True)
    subprocess.run(["git", "-C", str(local_repo), "branch", "-M", "main"], check=True)
    (local_repo / "README.md").write_text("# Private Profiles\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(local_repo), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(local_repo), "commit", "-m", "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(local_repo), "push", "-u", "origin", "main"], check=True, capture_output=True)

    lib = ProfileLibrary(
        tmp_path / "unused",
        repo_dir=local_repo,
        repo_url=str(bare_remote),
        auto_sync=False,
    )

    initial = lib.upsert_initial_profile(
        "https://app.example.test/dashboard",
        kind="url",
        mission_id="m-001",
        profile_dict={
            "open_ports": [{"port": 443, "proto": "tcp", "service": "https", "version": "nginx"}],
            "tech_stack": ["nginx", "react"],
            "endpoint_samples": ["https://app.example.test/api/v1/users"],
            "narrative": "SPA frontend backed by REST API behind nginx.",
        },
        tools_used=[{"tool": "http_probe", "summary": "Discovered 1 endpoint"}],
        available_tools={"http_probe", "surface_intel", "auth_fuzz", "strixctl", "nuclei"},
        operator_attachments=[{"filename": "scope.md", "content": "Focus on billing and tier upgrades."}],
        operator_notes="Check pro tier access controls.",
    )

    slug = target_to_slug("https://app.example.test")
    assert initial["slug"] == slug
    assert "Last Updated:" in initial["markdown"]
    assert "`http_probe`" in initial["markdown"]
    assert "strixctl" in initial["selected_harnesses"]
    assert "Focus on billing and tier upgrades." in initial["markdown"]

    # Incremental update with a verified finding and a secondary harness
    updated = lib.record_increment(
        "https://app.example.test",
        mission_id="m-001",
        tool_name="strixctl",
        summary="Strix validated IDOR PoC",
        endpoints=["https://app.example.test/api/v1/billing/tier"],
        verified_findings=[
            {
                "tier": "TIER_A",
                "severity": "HIGH",
                "title": "Cross-tenant BOLA on billing tier",
                "cve_cwe": "CWE-639",
                "affected_asset": "https://app.example.test/api/v1/billing/tier",
                "verifier_type": "strix_poc_validated",
                "proof_summary": "Authenticated user B retrieved user A billing object.",
            }
        ],
        kind="url",
    )
    assert len(updated["findings"]) == 1
    assert "Secondary Harness" in updated["markdown"]
    assert "Cross-tenant BOLA on billing tier" in updated["markdown"]

    # Sync to bare git remote
    sync_res = lib.sync_to_remote(slug, "test sync")
    assert sync_res["ok"] is True
    assert sync_res["last_sync_status"] == "synced"

    # Verify single daily commit landed on bare remote
    log_out = subprocess.run(
        ["git", "--git-dir", str(bare_remote), "log", "main", "--oneline", "-n", "2"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "vault(" in log_out and "daily sync" in log_out

    # A second automated sync on the same day must be deferred (no extra commit/push)
    deferred_res = lib.sync_to_remote(slug, "second update same day")
    assert deferred_res["ok"] is True
    assert deferred_res["status"] == "deferred_daily_sync"


def test_api_profiles_retest_and_chat_file_attachments(tmp_path: Path) -> None:
    cfg = HarnessConfig()
    cfg.mission.min_iterations = 1
    cfg.mission.max_iterations = 2
    cfg.mission.profiling_enabled = True

    router = LlamaSwapRouter(cfg.llm)
    app = create_app(cfg, runtime_dir=tmp_path, router=router, custom_executor=_mock_executor)
    app.state.runtime.resource_guard._memory_reader = _fake_mem

    with TestClient(app) as client:
        # 1. Seed a profile via ProfileLibrary & verify GET /api/profiles + /raw
        rt = app.state.runtime
        rt.profile_library.upsert_initial_profile(
            "https://app.example.test",
            kind="url",
            mission_id="m-seed",
            profile_dict={
                "open_ports": [{"port": 443, "proto": "tcp", "service": "https"}],
                "tech_stack": ["nginx", "fastapi"],
                "endpoint_samples": ["https://app.example.test/api/health"],
                "narrative": "Seeded test web application.",
            },
            tools_used=[{"tool": "http_probe", "summary": "Baseline recon"}],
            available_tools={"http_probe", "surface_intel", "auth_fuzz", "strixctl"},
        )

        list_resp = client.get("/api/profiles")
        assert list_resp.status_code == 200
        profiles = list_resp.json()["profiles"]
        assert len(profiles) == 1
        slug = profiles[0]["slug"]
        assert profiles[0]["target"] == "https://app.example.test"

        detail_resp = client.get(f"/api/profiles/{slug}")
        assert detail_resp.status_code == 200
        assert "Application Security Profile" in detail_resp.json()["profile"]["markdown"]

        raw_resp = client.get(f"/api/profiles/{slug}/raw")
        assert raw_resp.status_code == 200
        assert "Last Updated:" in raw_resp.text

        # 2. Trigger re-test on the already profiled application with additional info + attachment
        retest_resp = client.post(
            f"/api/profiles/{slug}/retest",
            json={
                "additional_info": "Focus on /api/v1/billing and check role escalation.",
                "autonomy_mode": "autonomous",
                "offensive_mode": "posture",
                "max_steps": 1,
                "attachments": [
                    {"filename": "retest-notes.md", "content": "Known staging endpoint: /api/v1/billing/upgrade"}
                ],
            },
        )
        assert retest_resp.status_code == 200
        retest_data = retest_resp.json()
        assert retest_data["target"] == "https://app.example.test"
        assert retest_data["mission_id"].startswith("m-")

        # 3. Send a chat message with an attached instruction file specifying a new target
        chat_resp = client.post(
            "/api/chat",
            json={
                "message": "/pen-test-app please assess the target described in the attached file",
                "autonomy_mode": "autonomous",
                "attachments": [
                    {
                        "filename": "target-brief.md",
                        "content": "Target URL: https://portal.example.test\nTest auth bypass and BOLA.",
                    }
                ],
            },
        )
        assert chat_resp.status_code == 200
        chat_data = chat_resp.json()
        assert chat_data["detected_target"] == "https://portal.example.test"
        # BOLA objective without credentials triggers Socratic pre-mission clarification even in autonomous mode
        if chat_data.get("intent") == "clarify_mission":
            follow_resp = client.post(
                "/api/chat",
                json={"message": "proceed", "autonomy_mode": "autonomous"},
            )
            assert follow_resp.status_code == 200
            chat_data = follow_resp.json()
        assert chat_data["started_mission"] is True

        # Verify attached instruction file was saved to the target's permanent profile
        portal_prof = rt.profile_library.get_profile_by_target("https://portal.example.test")
        assert portal_prof is not None
        assert "target-brief.md" in portal_prof["markdown"]
        assert "Test auth bypass and BOLA." in portal_prof["markdown"]
