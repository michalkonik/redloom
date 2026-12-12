"""Tests for /create-bounty-document skill, BountyProgramLibrary, vault sync, and pen-test confirmation flow."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from harness.config import HarnessConfig
from harness.core import bounty_docs
from harness.core.bounty_docs import BountyProgramLibrary, _is_antibot_challenge
from harness.core.profile_library import ProfileLibrary
from harness.core.resource_guard import MemorySnapshot
from harness.llm.router import LlamaSwapRouter
from harness.server.app import create_app


def _fake_mem() -> MemorySnapshot:
    return MemorySnapshot(total_gb=64.0, available_gb=32.0, used_pct=50.0)


def _mock_ywh_payload() -> dict[str, Any]:
    return {
        "title": "Demo Shop Bug Bounty",
        "business_unit": {"name": "Demo Corp"},
        "bounty_reward_min": 100,
        "bounty_reward_max": 5000,
        "user_agent": "YesWeHack-DemoShop",
        "scopes": [
            {"scope": "https://shop.demo.test", "scope_type_name": "Web application", "asset_value": "CRITICAL"},
            {"scope": "https://api.demo.test", "scope_type_name": "API", "asset_value": "HIGH"},
        ],
        "out_of_scope": ["https://blog.demo.test"],
        "qualifying_vulnerability": ["IDOR / BOLA", "SQL Injection", "Authentication Bypass", "RCE"],
        "non_qualifying_vulnerability": ["Self-XSS", "Missing HSTS"],
        "reward_grid_critical": {
            "bounty_low": 100,
            "bounty_medium": 500,
            "bounty_high": 2000,
            "bounty_critical": 5000,
        },
    }


def test_antibot_detection_never_bypasses() -> None:
    assert _is_antibot_challenge(403, {"cf-mitigated": "challenge"}, "<html>Just a moment...</html>") is True
    assert _is_antibot_challenge(200, {}, "<html>Normal bug bounty policy</html>") is False


def test_bounty_document_creation_and_vault_git_sync(tmp_path: Path, monkeypatch) -> None:
    bare_remote = tmp_path / "vault.git"
    subprocess.run(["git", "init", "--bare", str(bare_remote)], check=True, capture_output=True)
    local_repo = tmp_path / "bounties-hunter-vault"
    subprocess.run(["git", "clone", str(bare_remote), str(local_repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(local_repo), "config", "user.email", "test@example.local"], check=True)
    subprocess.run(["git", "-C", str(local_repo), "config", "user.name", "tester"], check=True)
    subprocess.run(["git", "-C", str(local_repo), "branch", "-M", "main"], check=True)
    (local_repo / "README.md").write_text("# Vault\n", encoding="utf-8")
    (local_repo / "profiles").mkdir(exist_ok=True)
    (local_repo / "bounties").mkdir(exist_ok=True)
    (local_repo / "profiles" / ".gitkeep").write_text("", encoding="utf-8")
    (local_repo / "bounties" / ".gitkeep").write_text("", encoding="utf-8")
    subprocess.run(["git", "-C", str(local_repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(local_repo), "commit", "-m", "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(local_repo), "push", "-u", "origin", "main"], check=True, capture_output=True)

    async def _fake_fetch(url: str, *, timeout_s: float = 25.0):
        data = _mock_ywh_payload()
        return {
            "ok": True,
            "source": "public_api",
            "fetched_url": url,
            "status_code": 200,
            "blocked_by_antibot": False,
            "json_data": data,
            "text": json.dumps(data),
            "title": data["title"],
        }

    monkeypatch.setattr(bounty_docs, "fetch_bounty_page", _fake_fetch)

    plib = ProfileLibrary(tmp_path / "unused", repo_dir=local_repo, repo_url=str(bare_remote), auto_sync=False)
    blib = BountyProgramLibrary(local_repo / "bounties", profile_library=plib, router=None)

    import asyncio

    res = asyncio.run(blib.create_from_url("https://yeswehack.com/programs/demo-shop", sync_remote=False))
    assert res["ok"] is True
    b = res["bounty"]
    md = b["markdown"]
    assert "Demo Shop Bug Bounty" in md
    assert "https://shop.demo.test" in md
    assert "5000 EUR" in md
    assert "IDOR / BOLA" in md
    assert "What the Pen-Test MUST NOT Do" in md
    assert "https://blog.demo.test" in md
    assert "YesWeHack-DemoShop" in md

    sync_res = plib.sync_to_remote(f"bounty-{b['slug']}", "add demo bounty")
    assert sync_res["ok"] is True
    log_out = subprocess.run(
        ["git", "--git-dir", str(bare_remote), "log", "main", "--oneline", "-n", "2"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "add demo bounty" in log_out


def test_chat_create_bounty_document_then_confirm_pentest(tmp_path: Path, monkeypatch) -> None:
    async def _fake_fetch(url: str, *, timeout_s: float = 25.0):
        data = _mock_ywh_payload()
        return {
            "ok": True,
            "source": "public_api",
            "fetched_url": url,
            "status_code": 200,
            "blocked_by_antibot": False,
            "json_data": data,
            "text": json.dumps(data),
            "title": data["title"],
        }

    monkeypatch.setattr(bounty_docs, "fetch_bounty_page", _fake_fetch)

    def _mock_exec(cmd: list[str], _env: dict[str, str], _timeout: float):
        return 0, json.dumps({"status_code": 200, "endpoints": [], "assets": [], "candidate_findings": [], "signals": {}}), "", False

    cfg = HarnessConfig()
    cfg.mission.min_iterations = 1
    cfg.mission.max_iterations = 1
    router = LlamaSwapRouter(cfg.llm)
    app = create_app(cfg, runtime_dir=tmp_path, router=router, custom_executor=_mock_exec)
    app.state.runtime.resource_guard._memory_reader = _fake_mem

    with TestClient(app) as client:
        # Step 1: Run /create-bounty-document <url> in chat
        r1 = client.post(
            "/api/chat",
            json={
                "message": "/create-bounty-document https://yeswehack.com/programs/demo-shop",
                "autonomy_mode": "autonomous",
            },
        )
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["intent"] == "create_bounty_document"
        assert d1["started_mission"] is False
        assert "Would you like me to start a pen-test" in d1["reply"]
        assert "https://shop.demo.test" in d1["reply"]

        # Verify GET /api/bounties + /raw
        blist = client.get("/api/bounties")
        assert blist.status_code == 200
        bounties = blist.json()["bounties"]
        assert len(bounties) == 1
        slug = bounties[0]["slug"]
        raw = client.get(f"/api/bounties/{slug}/raw")
        assert raw.status_code == 200
        assert "Financial Reward Qualification Matrix" in raw.text

        # Step 2: Operator confirms "yes" -> launches pen-test on in-scope target with bounty brief attached
        r2 = client.post(
            "/api/chat",
            json={
                "message": "yes",
                "autonomy_mode": "autonomous",
            },
        )
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["started_mission"] is True
        assert d2["detected_target"] == "https://shop.demo.test"
        assert d2["mission_id"].startswith("m-")
