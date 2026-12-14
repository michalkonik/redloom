"""Tests for AI-first bounty program extraction, chat Markdown rendering, and AI-driven clarifications."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from harness.config import HarnessConfig
from harness.core.bounty_docs import BountyProgramLibrary, _platform_public_api_url
from harness.core.chat_agent import OperatorChatAgent
from harness.core.profile_library import ProfileLibrary
from harness.core.resource_guard import ResourceGuard
from harness.models import AutonomyMode


def test_intigriti_public_api_url_uses_app_subdomain() -> None:
    api = _platform_public_api_url("https://app.intigriti.com/programs/allegro/allegrobugbounty/detail")
    assert api == "https://app.intigriti.com/api/core/public/programs/allegro/allegrobugbounty"


def test_filter_junk_targets_strips_cdn_and_truncated_hosts() -> None:
    raw = [
        {"asset": "https://www.datocm", "asset_type": "url"},
        {"asset": "https://cdn-cookieyes.com/script.js", "asset_type": "url"},
        {"asset": "*.allegro.pl.allegrosandbox.pl", "asset_type": "domain"},
    ]
    cleaned = BountyProgramLibrary._filter_junk_targets(raw)
    assert [x["asset"] for x in cleaned] == ["*.allegro.pl.allegrosandbox.pl"]


def test_prepare_source_for_ai_extracts_semantic_sections_from_intigriti_json() -> None:
    fetched = {
        "json_data": {
            "name": "Allegro Bug Bounty",
            "companyName": "Allegro sp. z o.o.",
            "description": "<p>Leading e-commerce marketplace in Poland.</p>",
            "inScopes": [{"endpoint": "*.allegro.pl.allegrosandbox.pl"}],
            "bountyTables": [{"tier": "Critical", "min": 2500, "max": 3500}],
            "rulesOfEngagements": "<p>Never test production.</p>",
            "lastContributors": [{"avatar": "x" * 20000}],
        }
    }
    digest = BountyProgramLibrary._prepare_source_for_ai(fetched, "", "")
    assert "Allegro sp. z o.o." in digest
    assert "*.allegro.pl.allegrosandbox.pl" in digest
    assert "2500" in digest
    assert "Never test production." in digest
    assert "lastContributors" not in digest


@pytest.mark.asyncio
async def test_llm_extract_spec_trusts_ai_over_regex_fallback_and_renders_overview(tmp_path: Path) -> None:
    fake_router = AsyncMock()
    fake_router.chat.return_value = SimpleNamespace(
        content="{}",
        parsed_json={
            "program_name": "Allegro Bug Bounty",
            "organization": "Allegro sp. z o.o.",
            "program_overview": "Allegro is Poland's largest e-commerce platform; testing is strictly scoped to sandbox environments.",
            "reward_summary": "€100 - €3,500",
            "in_scope_targets": [
                {"asset": "*.allegro.pl.allegrosandbox.pl", "asset_type": "domain", "tier": "high", "notes": "Sandbox only"}
            ],
            "qualifying_findings": [
                {"severity_or_category": "Critical", "reward_amount": "€2,500 - €3,500", "qualifying_vulns": "RCE/ATO", "notes": ""}
            ],
            "conditions_of_success": ["First reporter of reproducible PoC on sandbox."],
            "must_not_do": ["Never test production *.allegro.pl."],
        },
    )
    blib = BountyProgramLibrary(tmp_path / "bounties", router=fake_router)
    fallback = {
        "program_name": "wrong-slug",
        "organization": "Intigriti",
        "in_scope_targets": [{"asset": "https://www.datocm", "asset_type": "url", "tier": "standard", "notes": ""}],
        "qualifying_findings": [],
        "conditions_of_success": [],
        "must_not_do": [],
    }
    merged = await blib._llm_extract_spec(
        "https://app.intigriti.com/programs/allegro/allegrobugbounty/detail",
        "Intigriti",
        "Allegro sandbox policy text",
        "",
        fallback,
    )
    assert merged["organization"] == "Allegro sp. z o.o."
    assert [x["asset"] for x in merged["in_scope_targets"]] == ["*.allegro.pl.allegrosandbox.pl"]
    assert "program_overview" in merged
    md = blib.render_markdown({**merged, "bounty_id": "BP-0002", "platform": "Intigriti", "source_url": "https://app.intigriti.com/programs/allegro/allegrobugbounty/detail"})
    assert "## Program Overview" in md
    assert "Allegro is Poland's largest e-commerce platform" in md
    assert "datocm" not in md


@pytest.mark.asyncio
async def test_chat_agent_does_not_nag_for_account_already_in_bounty_brief(tmp_path: Path) -> None:
    cfg = HarnessConfig()
    cfg.paths.tools_root = str(tmp_path / "tools")
    cfg.paths.profiles_repo_dir = str(tmp_path / "vault")
    cfg.paths.profiles_auto_sync = False

    rg = ResourceGuard(cfg.resource_guard, memory_reader=lambda: (128.0, 64.0, 50.0))
    prof_lib = ProfileLibrary(tmp_path / "profiles", auto_sync=False)
    bounty_lib = BountyProgramLibrary(tmp_path / "bounties", profile_library=prof_lib, router=None)
    agent = OperatorChatAgent(
        config=cfg,
        router=None,
        resource_guard=rg,
        tools_root=tmp_path / "tools",
        profile_library=prof_lib,
        bounty_library=bounty_lib,
    )
    bounty_doc = {
        "bounty_id": "BP-0004",
        "program_name": "Dashboard | ITC",
        "operator_objective": "Upgrade account tier from lite to pro.",
        "test_accounts": [{"email": "tester@example.com", "role": "lite", "password": "", "token": "", "notes": "Described in brief"}],
        "must_not_do": ["No DoS."],
        "markdown": "## 6. Test Accounts\n| lite | tester@example.com |",
    }
    ledger = await agent._build_mission_intake_ledger(
        message="execute the BP-0004 bounty program to earn the reward",
        combined_message="execute the BP-0004 bounty program to earn the reward",
        target="https://app.intothecryptoverse.com",
        bounty_doc=bounty_doc,
        has_md_attachment=False,
        force_interview=False,
    )
    assert ledger["convergence"] == "converged"
    assert ledger["open_questions"] == []


def test_chat_ui_renders_markdown_for_agent_messages() -> None:
    root = Path(__file__).resolve().parent.parent / "harness" / "server" / "static"
    app_js = (root / "app.js").read_text(encoding="utf-8")
    styles_css = (root / "styles.css").read_text(encoding="utf-8")
    assert "renderMarkdownToHtml(text)" in app_js
    assert "chat-md md-body" in app_js
    assert ".msg .chat-md" in styles_css
