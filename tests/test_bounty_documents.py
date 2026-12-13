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


def test_unique_bp_and_app_ids_account_skill_and_chat_id_resolution(tmp_path: Path, monkeypatch) -> None:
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
        # 1. Create bounty doc -> gets unique BP-0001 ID in filename & content
        r1 = client.post(
            "/api/chat",
            json={"message": "/create-bounty-document https://yeswehack.com/programs/demo-shop"},
        )
        assert r1.status_code == 200
        assert "BP-0001" in r1.json()["reply"]

        b = client.get("/api/bounties/BP-0001").json()["bounty"]
        assert b["bounty_id"] == "BP-0001"
        assert Path(b["md_path"]).name.startswith("BP-0001-")
        assert "# [BP-0001]" in b["markdown"]

        # 2. Use /add-bounty-account skill with BP-0001 to store test account details
        r_acc = client.post(
            "/api/chat",
            json={
                "message": "/add-bounty-account BP-0001 email=hunter1@demo.test password=SecretPass123 role=lite login_url=https://shop.demo.test/login"
            },
        )
        assert r_acc.status_code == 200
        assert r_acc.json()["intent"] == "add_bounty_account"
        assert "BP-0001" in r_acc.json()["reply"]

        b_after = client.get("/api/bounties/BP-0001").json()["bounty"]
        assert len(b_after["test_accounts"]) == 1
        assert "hunter1@demo.test" in b_after["markdown"]
        assert "SecretPass123" in b_after["markdown"]
        assert "https://shop.demo.test/login" in b_after["markdown"]

        # 3. Create linked profile for https://shop.demo.test -> gets matching BP-0001-APP-01 ID
        rt = app.state.runtime
        prof = rt.profile_library.upsert_initial_profile(
            "https://shop.demo.test",
            kind="url",
            mission_id="m-link",
            profile_dict={"open_ports": [], "tech_stack": ["nginx"], "endpoint_samples": []},
            bounty_id="BP-0001",
        )
        assert prof["profile_id"] == "BP-0001-APP-01"
        assert prof["bounty_id"] == "BP-0001"
        assert Path(prof["md_path"]).name.startswith("BP-0001-APP-01-")
        assert "# [BP-0001-APP-01]" in prof["markdown"]
        assert "Linked Bounty Program ID:** `BP-0001`" in prof["markdown"]

        # 4. Operator talks to the hunter using the Profile ID (BP-0001-APP-01) -> resolves target & starts mission
        r_go = client.post(
            "/api/chat",
            json={"message": "/pen-test-app BP-0001-APP-01 focus on checkout", "autonomy_mode": "autonomous"},
        )
        assert r_go.status_code == 200
        assert r_go.json()["started_mission"] is True
        assert r_go.json()["detected_target"] == "https://shop.demo.test"

        # 5. Also verify REST API account addition by linked Profile ID (BP-0001-APP-01 -> BP-0001)
        r_api_acc = client.post(
            "/api/bounties/BP-0001-APP-01/accounts",
            json={"email": "hunter2@demo.test", "token": "tok_second_user", "role": "user_b"},
        )
        assert r_api_acc.status_code == 200
        assert len(r_api_acc.json()["bounty"]["test_accounts"]) == 2


def test_create_bounty_document_direct_app_url_captures_tier_switch_and_account(tmp_path: Path, monkeypatch):
    """Operator-supplied direct app URL + tier-switch goal + email + 'no limitations' must all be preserved."""
    cfg = HarnessConfig()
    app = create_app(cfg, runtime_dir=tmp_path)

    async def fake_fetch_app(url: str, *, timeout_s: float = 25.0):
        return {
            "ok": True,
            "source": "html",
            "blocked_by_antibot": False,
            "title": "Dashboard | ITC",
            "text": "Dashboard | ITC login",
            "json_data": None,
        }

    monkeypatch.setattr("harness.core.bounty_docs.fetch_bounty_page", fake_fetch_app)

    client = TestClient(app)
    prompt = (
        '/create-bounty-document for https://app.intothecryptoverse.com application. '
        'The owners pay bounty price for changing tier of the michal.konik.praca@gmail.com user from "lite" to "pro". '
        'The user currently exists, but can only display data (use endpoints) accessible in the lite tier. '
        'There are no limitations from the bounty providers, so we can use any tools and Technics that we want.'
    )
    resp = client.post("/api/chat", json={"message": prompt})
    assert resp.status_code == 200
    body = resp.json()
    assert "BP-0001" in body["reply"]
    assert "https://app.intothecryptoverse.com" in body["reply"]
    assert "Would you like me to start a pen-test" in body["reply"]

    b = client.get("/api/bounties/BP-0001").json()["bounty"]
    md = b["markdown"]
    assert "## 0. Operator-Specified Bounty Objective & Custom Brief" in md
    assert "lite" in md and "pro" in md
    assert "michal.konik.praca@gmail.com" in md
    assert any(t.get("asset") == "https://app.intothecryptoverse.com" for t in b["in_scope_targets"])
    assert len(b["qualifying_findings"]) >= 1
    assert any("lite" in str(q).lower() and "pro" in str(q).lower() for q in b["qualifying_findings"])
    assert len(b["test_accounts"]) == 1
    assert b["test_accounts"][0]["email"] == "michal.konik.praca@gmail.com"
    assert b["test_accounts"][0]["role"] == "lite"
    assert b["recommended_offensive_mode"] == "aggressive"

