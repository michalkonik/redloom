"""Tests for `/update-bounty-document` skill, AI-powered bounty updates, and smart chat intent routing."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from harness.config import HarnessConfig
from harness.core.bounty_docs import BountyProgramLibrary
from harness.core.chat_agent import OperatorChatAgent
from harness.core.markdown_brain import MarkdownBrain
from harness.core.profile_library import ProfileLibrary
from harness.core.resource_guard import ResourceGuard
from harness.models import AutonomyMode
from harness.server.app import create_app


def _seed_bp0004(bounty_lib: BountyProgramLibrary, *, password: str = "ExistingSecret!") -> dict[str, Any]:
    meta = {
        "bounty_id": "BP-0004",
        "slug": "dashboard-itc",
        "file_stem": "BP-0004-dashboard-itc",
        "program_name": "Dashboard | ITC",
        "organization": "app.intothecryptoverse.com",
        "platform": "app.intothecryptoverse.com",
        "source_url": "https://app.intothecryptoverse.com",
        "submission_url": "https://app.intothecryptoverse.com",
        "reward_summary": "Custom Bounty Award — Escalate `lite` -> `pro` tier access",
        "operator_objective": "Upgrade account tier for `michal.konik.praca@gmail.com` from `lite` to `pro`.",
        "operator_brief": "The owners pay bounty price for changing tier of michal.konik.praca@gmail.com from lite to pro.",
        "recommended_offensive_mode": "aggressive",
        "in_scope_targets": [
            {
                "asset": "https://app.intothecryptoverse.com",
                "asset_type": "url",
                "tier": "primary",
                "notes": "Primary target application",
            }
        ],
        "out_of_scope_assets": [],
        "qualifying_findings": [
            {
                "severity_or_category": "Critical / Primary Bounty Objective",
                "reward_amount": "Full Program Bounty Award",
                "qualifying_vulns": "Privilege / Tier Escalation (`lite` -> `pro`)",
                "notes": "",
            }
        ],
        "conditions_of_success": ["Demonstrate upgrading from `lite` to `pro`."],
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
                "password": password,
                "token": "",
                "login_url": "",
                "notes": "Existing lite tier account",
                "added_at": "2026-12-13T00:10:28Z",
            }
        ],
        "last_updated": "2026-12-13T00:10:28Z",
    }
    md_path, meta_path = bounty_lib._paths("BP-0004-dashboard-itc")
    md_text = bounty_lib.render_markdown(meta)
    meta["md_path"] = str(md_path)
    md_path.write_text(md_text, encoding="utf-8")
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return bounty_lib.get_bounty("BP-0004")  # type: ignore[return-value]


class _FakeSmartRouter:
    """Deterministic fake LLM router simulating structured JSON responses for routing, update, and Q&A."""

    def __init__(self, handler) -> None:
        self._handler = handler
        self.config = SimpleNamespace(base_url="http://127.0.0.1:8080/v1")
        self.role_assignments = {"orchestrator": "qwen3.8-flash-next-uncensored"}
        self.single_model_mode = False
        self.calls: list[dict[str, Any]] = []

    def get_model_for_role(self, role: str) -> str:
        return "qwen3.8-flash-next-uncensored"

    def get_cached_models(self) -> list[dict[str, Any]]:
        return [{"id": "qwen3.8-flash-next-uncensored", "loaded": True}]

    def get_parallel_capacity(self) -> dict[str, int]:
        return {"max_parallel_llm_instances": 2, "max_parallel_agents": 4, "slots_per_llm": 2}

    def is_refusal(self, text: str) -> bool:
        return False

    async def chat(self, *, role: str, messages: list[dict[str, Any]], **kwargs):
        self.calls.append({"role": role, "messages": messages, "kwargs": kwargs})
        return self._handler(role, messages, kwargs)


def test_update_bounty_document_skill_discovered_by_brain_and_api(tmp_path: Path) -> None:
    cfg = HarnessConfig()
    brain = MarkdownBrain(program_md_path=cfg.paths.resolve_program_md())
    names = {sk["dir"] for sk in brain.list_skills()}
    assert "update-bounty-document" in names

    cfg.paths.tools_root = str(tmp_path / "tools")
    cfg.paths.profiles_repo_dir = str(tmp_path / "vault")
    cfg.paths.profiles_auto_sync = False
    app = create_app(cfg, runtime_dir=tmp_path / "rt")
    client = TestClient(app)
    resp = client.get("/api/skills")
    assert resp.status_code == 200
    cmds = {s["command"] for s in resp.json()["skills"]}
    assert "/update-bounty-document" in cmds


@pytest.mark.asyncio
async def test_exact_operator_prompt_routes_to_update_bounty_not_inspect_or_scan(tmp_path: Path) -> None:
    """Exact operator repro: natural-language request to add login/OTP info to BP-0004."""
    cfg = HarnessConfig()
    vault = tmp_path / "vault"
    prof_lib = ProfileLibrary(vault / "profiles", repo_dir=vault, auto_sync=False)
    bounty_lib = BountyProgramLibrary(vault / "bounties", profile_library=prof_lib, router=None)
    _seed_bp0004(bounty_lib, password="")

    rg = ResourceGuard(cfg.resource_guard, memory_reader=lambda: (128.0, 64.0, 50.0))
    agent = OperatorChatAgent(
        config=cfg,
        router=None,  # type: ignore[arg-type]
        resource_guard=rg,
        tools_root=tmp_path / "tools",
        profile_library=prof_lib,
        bounty_library=bounty_lib,
    )

    operator_msg = (
        "Add information in the BP-0004 bounty program that the agent can login to "
        "michal.konik.praca@gmail.com account and then inspect the app from the lite tier "
        "perspective, because it opens a lot of endpoints. Once the agent tries to login with "
        "this address, there will be a new email received in the gmail box, so the agent must "
        "open this email and use the temp password/code to authenticate and login."
    )
    res = await agent.handle_message(operator_msg, autonomy_mode=AutonomyMode.AUTONOMOUS)

    assert res.intent == "update_bounty_document"
    assert res.should_start_mission is False
    assert res.tool_runs == []
    assert res.metadata.get("skill") == "update-bounty-document"
    assert res.metadata.get("bounty_id") == "BP-0004"
    assert "Updated Bounty Program Brief" in res.reply
    assert "Sessions" in res.reply  # Honest operational note about Gmail OTP / session import

    updated = bounty_lib.get_bounty("BP-0004")
    assert updated is not None
    assert updated["operator_objective"].startswith("Upgrade account tier")
    assert len(updated["in_scope_targets"]) == 1
    assert any("temp password/code" in n for n in (updated.get("testing_notes") or []))
    md = updated["markdown"]
    assert "### Operational, Authentication & Testing Notes" in md
    assert "### Account Notes & Login Details" in md
    assert "gmail" in md.lower()


@pytest.mark.asyncio
async def test_explicit_slash_update_bounty_document_with_ai_merge_preserves_secrets(tmp_path: Path) -> None:
    """Explicit `/update-bounty-document BP-0004 ...` merges AI patch without wiping existing passwords."""
    cfg = HarnessConfig()
    vault = tmp_path / "vault"
    prof_lib = ProfileLibrary(vault / "profiles", repo_dir=vault, auto_sync=False)

    def _ai_patch_handler(role: str, messages: list[dict[str, Any]], kwargs: dict[str, Any]):
        patch_obj = {
            "change_summary": [
                "Added lite-tier email OTP login workflow to Operational & Testing Notes.",
                "Updated michal.konik.praca@gmail.com account notes with email verification code flow.",
            ],
            "assistant_notes": "RedLoom cannot open Gmail directly; import the session via Sessions after entering the OTP code.",
            "testing_notes": [
                "Log in as michal.konik.praca@gmail.com to inspect lite-tier authenticated endpoints (triggers email temp code sent to Gmail)."
            ],
            "account_updates": [
                {
                    "email": "michal.konik.praca@gmail.com",
                    "username": "michal.konik.praca@gmail.com",
                    "role": "lite",
                    "notes": "Login sends one-time temp code to Gmail inbox; opens lite-tier endpoints.",
                }
            ],
        }
        return SimpleNamespace(content=json.dumps(patch_obj), parsed_json=patch_obj)

    router = _FakeSmartRouter(_ai_patch_handler)
    bounty_lib = BountyProgramLibrary(vault / "bounties", profile_library=prof_lib, router=router)  # type: ignore[arg-type]
    _seed_bp0004(bounty_lib, password="KeepThisPassword123")

    rg = ResourceGuard(cfg.resource_guard, memory_reader=lambda: (128.0, 64.0, 50.0))
    agent = OperatorChatAgent(
        config=cfg,
        router=router,  # type: ignore[arg-type]
        resource_guard=rg,
        tools_root=tmp_path / "tools",
        profile_library=prof_lib,
        bounty_library=bounty_lib,
    )

    res = await agent.handle_message(
        "/update-bounty-document BP-0004 Login uses email temp code sent to Gmail for michal.konik.praca@gmail.com"
    )
    assert res.intent == "update_bounty_document"
    assert res.should_start_mission is False

    updated = bounty_lib.get_bounty("BP-0004")
    assert updated is not None
    # Existing secret must NOT be wiped by account_updates omitting password!
    assert updated["test_accounts"][0]["password"] == "KeepThisPassword123"
    assert "one-time temp code" in updated["test_accounts"][0]["notes"]
    assert "one-time temp code" in updated["markdown"]


@pytest.mark.asyncio
async def test_chat_agent_does_not_assume_too_quickly_on_questions_or_ambiguous_bounty_mentions(tmp_path: Path) -> None:
    """Agent must NOT launch scans/missions when operator asks a question or makes an ambiguous remark about BP-0004."""
    cfg = HarnessConfig()
    vault = tmp_path / "vault"
    prof_lib = ProfileLibrary(vault / "profiles", repo_dir=vault, auto_sync=False)
    bounty_lib = BountyProgramLibrary(vault / "bounties", profile_library=prof_lib, router=None)
    _seed_bp0004(bounty_lib)
    rg = ResourceGuard(cfg.resource_guard, memory_reader=lambda: (128.0, 64.0, 50.0))

    # Case A: Offline ambiguous declarative mention of BP-0004 -> clarify (NEVER auto-launch!)
    offline_agent = OperatorChatAgent(
        config=cfg,
        router=None,  # type: ignore[arg-type]
        resource_guard=rg,
        tools_root=tmp_path / "tools",
        profile_library=prof_lib,
        bounty_library=bounty_lib,
    )
    ambig = await offline_agent.handle_message("BP-0004 uses Firebase auth and has lite and pro tiers.")
    assert ambig.intent == "clarify"
    assert ambig.should_start_mission is False
    assert ambig.tool_runs == []
    assert "/update-bounty-document BP-0004" in ambig.reply

    # Case B: Online LLM router routes capability question mentioning BP-0004 -> question (no scan!)
    def _smart_qa_router(role: str, messages: list[dict[str, Any]], kwargs: dict[str, Any]):
        schema = kwargs.get("json_schema") or {}
        if schema.get("title") == "OperatorChatIntent":
            data = {
                "intent": "question",
                "skill": "",
                "bounty_id": "BP-0004",
                "target": "https://app.intothecryptoverse.com",
                "reason": "Operator is asking a capability question about Gmail OTP login before running BP-0004.",
            }
            return SimpleNamespace(content=json.dumps(data), parsed_json=data)
        return SimpleNamespace(
            content="RedLoom cannot open your Gmail inbox directly; log in once and import the session via **Sessions**.",
            parsed_json=None,
        )

    router = _FakeSmartRouter(_smart_qa_router)
    smart_agent = OperatorChatAgent(
        config=cfg,
        router=router,  # type: ignore[arg-type]
        resource_guard=rg,
        tools_root=tmp_path / "tools",
        profile_library=prof_lib,
        bounty_library=bounty_lib,
    )
    qa = await smart_agent.handle_message(
        "Before we start BP-0004, can RedLoom automatically open my Gmail to grab the login code?"
    )
    assert qa.intent == "question"
    assert qa.should_start_mission is False
    assert qa.tool_runs == []
    assert "Sessions" in qa.reply
    # Verify the intent router received the live available_skills catalog including update-bounty-document
    first_user_payload = str(router.calls[0]["messages"][-1]["content"])
    assert "update-bounty-document" in first_user_payload

    # Case C: Specific question about a bounty brief uses LLM to answer directly instead of canned brief dump
    def _inspect_qa_router(role: str, messages: list[dict[str, Any]], kwargs: dict[str, Any]):
        schema = kwargs.get("json_schema") or {}
        if schema.get("title") == "OperatorChatIntent":
            data = {
                "intent": "inspect_bounty",
                "skill": "",
                "bounty_id": "BP-0004",
                "target": "https://app.intothecryptoverse.com",
                "reason": "Operator asked a specific question about BP-0004 guardrails.",
            }
            return SimpleNamespace(content=json.dumps(data), parsed_json=data)
        return SimpleNamespace(
            content="Per **BP-0004**, the only guardrail listed is to stay strictly within the authorized scope.",
            parsed_json=None,
        )

    inspect_agent = OperatorChatAgent(
        config=cfg,
        router=_FakeSmartRouter(_inspect_qa_router),  # type: ignore[arg-type]
        resource_guard=rg,
        tools_root=tmp_path / "tools",
        profile_library=prof_lib,
        bounty_library=bounty_lib,
    )
    guardrail_q = await inspect_agent.handle_message("What are the guardrails in BP-0004?")
    assert guardrail_q.intent == "inspect_bounty"
    assert guardrail_q.should_start_mission is False
    assert guardrail_q.metadata.get("llm_answered") is True
    assert "authorized scope" in guardrail_q.reply


def test_api_update_bounty_document_endpoint(tmp_path: Path) -> None:
    cfg = HarnessConfig()
    cfg.paths.tools_root = str(tmp_path / "tools")
    cfg.paths.profiles_repo_dir = str(tmp_path / "vault")
    cfg.paths.profiles_auto_sync = False

    app = create_app(cfg, runtime_dir=tmp_path / "rt")
    app.state.runtime.bounty_library.router = None
    _seed_bp0004(app.state.runtime.bounty_library)

    client = TestClient(app)
    r_ok = client.post(
        "/api/bounties/BP-0004/update",
        json={"instructions": "Add note that login uses temporary code emailed to michal.konik.praca@gmail.com."},
    )
    assert r_ok.status_code == 200
    body = r_ok.json()
    assert body["ok"] is True
    assert body["changes"]

    raw = client.get("/api/bounties/BP-0004/raw")
    assert raw.status_code == 200
    assert "temporary code emailed" in raw.text

    r_missing = client.post(
        "/api/bounties/BP-9999/update",
        json={"instructions": "Add note"},
    )
    assert r_missing.status_code == 404


@pytest.mark.asyncio
async def test_active_mission_answers_operator_questions_instead_of_swallowing_as_steer(tmp_path: Path) -> None:
    """During an active mission, operator questions get answered by the LLM in chat, while steering directives still steer."""
    cfg = HarnessConfig()
    vault = tmp_path / "vault"
    prof_lib = ProfileLibrary(vault / "profiles", repo_dir=vault, auto_sync=False)
    bounty_lib = BountyProgramLibrary(vault / "bounties", profile_library=prof_lib, router=None)
    _seed_bp0004(bounty_lib)
    rg = ResourceGuard(cfg.resource_guard, memory_reader=lambda: (128.0, 64.0, 50.0))

    def _qa_handler(role: str, messages: list[dict[str, Any]], kwargs: dict[str, Any]):
        schema = kwargs.get("json_schema") or {}
        if schema.get("title") == "OperatorChatIntent":
            data = {
                "intent": "question",
                "skill": "",
                "bounty_id": "BP-0004",
                "target": "https://app.intothecryptoverse.com",
                "reason": "Operator asked a question during an active mission.",
            }
            return SimpleNamespace(content=json.dumps(data), parsed_json=data)
        return SimpleNamespace(
            content="The 403 came from the Vercel Security Checkpoint; import an authenticated browser session via **Sessions**.",
            parsed_json=None,
        )

    agent = OperatorChatAgent(
        config=cfg,
        router=_FakeSmartRouter(_qa_handler),  # type: ignore[arg-type]
        resource_guard=rg,
        tools_root=tmp_path / "tools",
        profile_library=prof_lib,
        bounty_library=bounty_lib,
    )
    active = {
        "mission_id": "m-live1234",
        "target": "https://app.intothecryptoverse.com",
        "status": "RUNNING",
    }

    q_res = await agent.handle_message(
        "Why did http_probe get 403 on https://app.intothecryptoverse.com?",
        active_mission=active,
    )
    assert q_res.intent == "question"
    assert q_res.should_steer_mission is False
    assert "Vercel Security Checkpoint" in q_res.reply

    steer_res = await agent.handle_message(
        "stop using nuclei and focus on /api/v2/billing",
        active_mission=active,
    )
    assert steer_res.intent == "steer_mission"
    assert steer_res.should_steer_mission is True

