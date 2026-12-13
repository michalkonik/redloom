"""Tests for smart operator chat intent routing, vault bounty discovery, and ScopeGuard URL/CIDR safety."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from harness.config import HarnessConfig
from harness.core.bounty_docs import BountyProgramLibrary
from harness.core.chat_agent import OperatorChatAgent
from harness.core.profile_library import ProfileLibrary
from harness.core.resource_guard import ResourceGuard
from harness.llm.router import LlamaSwapRouter
from harness.models import AutonomyMode
from harness.server.app import create_app


def _seed_itc_bounty(bounty_lib: BountyProgramLibrary) -> dict[str, Any]:
    """Create a realistic BP-0004-dashboard-itc vault brief for testing."""
    meta = {
        "bounty_id": "BP-0004",
        "slug": "dashboard-itc",
        "file_stem": "BP-0004-dashboard-itc",
        "program_name": "Dashboard | ITC",
        "organization": "app.intothecryptoverse.com",
        "platform": "app.intothecryptoverse.com",
        "source_url": "https://app.intothecryptoverse.com",
        "submission_url": "https://app.intothecryptoverse.com",
        "reward_summary": 'Custom bounty for escalating account tier from "lite" to "pro"',
        "operator_objective": 'Find a way to change the tier of user michal.konik.praca@gmail.com from "lite" to "pro" on https://app.intothecryptoverse.com.',
        "operator_brief": 'The owners pay bounty price for changing tier of the michal.konik.praca@gmail.com user from "lite" to "pro".',
        "recommended_offensive_mode": "aggressive",
        "in_scope_targets": [
            {
                "asset": "https://app.intothecryptoverse.com",
                "asset_type": "web",
                "tier": "critical",
                "notes": "Primary target application",
            }
        ],
        "out_of_scope_assets": [],
        "qualifying_findings": [
            {
                "severity_or_category": "Critical / Primary Bounty Goal",
                "reward_amount": "Full Bounty Reward",
                "qualifying_vulns": 'Subscription/tier bypass escalating "lite" to "pro"',
                "notes": "",
            }
        ],
        "conditions_of_success": ['Demonstrate tier change from "lite" to "pro".'],
        "must_not_do": ["Stay within authorized scope."],
        "out_of_scope_vulns": [],
        "rate_limits_and_headers": [],
        "submission_requirements": ["Reproducible PoC"],
        "recommended_tools": ["auth_fuzz", "http_probe", "arjun"],
        "recommended_harnesses": ["strixctl"],
        "test_accounts": [
            {
                "role": "lite",
                "target_asset": "https://app.intothecryptoverse.com",
                "email": "michal.konik.praca@gmail.com",
                "username": "michal.konik.praca@gmail.com",
                "password": "",
                "token": "",
                "login_url": "",
                "notes": "Existing lite tier account",
                "added_at": "2026-12-13T00:00:00Z",
            }
        ],
        "last_updated": "2026-12-13T00:00:00Z",
    }
    md_path, meta_path = bounty_lib._paths("BP-0004-dashboard-itc")
    md_text = bounty_lib.render_markdown(meta)
    meta["md_path"] = str(md_path)
    md_path.write_text(md_text, encoding="utf-8")
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return bounty_lib.get_bounty("BP-0004")  # type: ignore[return-value]


def _make_agent(tmp_path: Path) -> tuple[OperatorChatAgent, BountyProgramLibrary]:
    cfg = HarnessConfig()
    cfg.paths.tools_root = str(tmp_path / "tools")
    cfg.paths.profiles_repo_dir = str(tmp_path / "vault")
    cfg.paths.profiles_auto_sync = False

    prof_lib = ProfileLibrary(
        tmp_path / "vault" / "profiles",
        repo_dir=tmp_path / "vault",
        auto_sync=False,
    )
    bounty_lib = BountyProgramLibrary(
        tmp_path / "vault" / "bounties",
        profile_library=prof_lib,
    )
    _seed_itc_bounty(bounty_lib)

    router = LlamaSwapRouter(cfg.llm)
    rg = ResourceGuard(cfg.resource_guard)
    agent = OperatorChatAgent(
        config=cfg,
        router=router,
        resource_guard=rg,
        tools_root=tmp_path / "tools",
        profile_library=prof_lib,
        bounty_library=bounty_lib,
    )
    return agent, bounty_lib


def test_ephemeral_scope_guard_never_puts_https_url_into_cidrs(tmp_path: Path) -> None:
    """Regression test: primary_target already in urls must never fall through to cidrs."""
    agent, _ = _make_agent(tmp_path)
    sg = agent._build_ephemeral_scope_guard(
        primary_target="https://app.intothecryptoverse.com",
        cidrs=[],
        hosts=[],
        urls=["https://app.intothecryptoverse.com"],
        extra_allowlist=["https://app.intothecryptoverse.com/api/v1"],
        local_subnets=[],
    )
    assert "https://app.intothecryptoverse.com" in sg.allowlist.urls
    assert all("http" not in c for c in sg.allowlist.cidrs)


@pytest.mark.asyncio
async def test_chat_agent_understands_earn_bounty_reward_by_file_stem(tmp_path: Path) -> None:
    """Exact operator repro: 'Earn the bounty reward described here: BP-0004-dashboard-itc'.

    Because BP-0004 targets lite->pro tier upgrade without a password/token, the agent first
    asks a Socratic impact-framed clarifying question (even in autonomous mode), then launches
    the mission once the operator answers.
    """
    agent, _ = _make_agent(tmp_path)
    turn1 = await agent.handle_message(
        "Earn the bounty reward described here: BP-0004-dashboard-itc",
        autonomy_mode=AutonomyMode.AUTONOMOUS,
    )
    assert turn1.intent == "clarify_mission"
    assert turn1.should_start_mission is False
    assert turn1.detected_target == "https://app.intothecryptoverse.com"
    assert turn1.metadata.get("bounty_id") == "BP-0004"
    assert "OQ-001" in turn1.reply
    assert "Why I'm asking" in turn1.reply

    # Operator replies -> converges and launches mission
    turn = await agent.handle_message(
        "Test unauthenticated first",
        autonomy_mode=AutonomyMode.AUTONOMOUS,
    )
    assert turn.should_start_mission is True
    assert turn.intent == "start_mission"
    assert turn.detected_target == "https://app.intothecryptoverse.com"
    assert "https://app.intothecryptoverse.com" in turn.detected_urls
    assert turn.metadata.get("bounty_id") == "BP-0004"
    assert turn.metadata.get("convergence") == "converged"
    bounty_att = turn.metadata.get("bounty_attachment")
    assert isinstance(bounty_att, dict)
    assert bounty_att["filename"] == "BP-0004-dashboard-itc.md"
    assert "lite" in bounty_att["content"].lower()
    assert "pro" in bounty_att["content"].lower()


@pytest.mark.asyncio
async def test_chat_agent_fuzzy_finds_bounty_without_bp_id(tmp_path: Path) -> None:
    """Operator refers to the target by domain/name without typing BP-0004 (or skips questions explicitly)."""
    agent, _ = _make_agent(tmp_path)
    turn = await agent.handle_message(
        "Let's pursue the intothecryptoverse bounty now, no questions",
        autonomy_mode=AutonomyMode.SEMI_AUTONOMOUS,
    )
    assert turn.should_start_mission is True
    assert turn.detected_target == "https://app.intothecryptoverse.com"
    assert turn.metadata.get("bounty_id") == "BP-0004"
    assert turn.metadata.get("bounty_attachment", {}).get("filename") == "BP-0004-dashboard-itc.md"


@pytest.mark.asyncio
async def test_chat_agent_inspects_and_lists_vault_bounties_without_scanning(tmp_path: Path) -> None:
    """Asking about stored bounties answers cleanly from vault without starting a mission."""
    agent, _ = _make_agent(tmp_path)

    list_turn = await agent.handle_message("What bounties do we have documented?")
    assert list_turn.should_start_mission is False
    assert list_turn.intent == "inspect_bounty"
    assert "BP-0004" in list_turn.reply
    assert "Dashboard | ITC" in list_turn.reply

    inspect_turn = await agent.handle_message("Summarize BP-0004-dashboard-itc")
    assert inspect_turn.should_start_mission is False
    assert inspect_turn.intent == "inspect_bounty"
    assert "BP-0004" in inspect_turn.reply
    assert "michal.konik.praca@gmail.com" in inspect_turn.reply
    assert agent.pending_bounty_confirmation is not None


def test_api_chat_earn_bounty_returns_200_json_and_starts_mission(tmp_path: Path) -> None:
    """End-to-end API test: POST /api/chat never returns 500 plain text and launches the mission."""
    cfg = HarnessConfig()
    cfg.paths.tools_root = str(tmp_path / "tools")
    cfg.paths.profiles_repo_dir = str(tmp_path / "vault")
    cfg.paths.profiles_auto_sync = False

    def fake_exec(adapter, target, args, timeout_s):
        return (0, "ok", "", False)

    app = create_app(cfg, custom_executor=fake_exec)
    _seed_itc_bounty(app.state.runtime.bounty_library)

    client = TestClient(app)
    resp1 = client.post(
        "/api/chat",
        json={
            "message": "Earn the bounty reward described here: BP-0004-dashboard-itc",
            "autonomy_mode": "autonomous",
        },
    )
    assert resp1.status_code == 200
    data1 = resp1.json()
    assert data1["intent"] == "clarify_mission"
    assert data1["started_mission"] is False
    assert data1["detected_target"] == "https://app.intothecryptoverse.com"

    resp = client.post(
        "/api/chat",
        json={
            "message": "proceed",
            "autonomy_mode": "autonomous",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["started_mission"] is True
    assert data["mission_id"]
    assert data["detected_target"] == "https://app.intothecryptoverse.com"
