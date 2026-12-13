"""Tests for screenshot bug fixes, 128GB Qwen3.8 parallelism, UI overhaul, and Socratic interview/bounty audit."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from harness.adapters.registry import AdapterRegistry
from harness.config import HarnessConfig, load_config
from harness.core.bounty_docs import BountyProgramLibrary, audit_bounty_understanding, fetch_bounty_page
from harness.core.chat_agent import OperatorChatAgent
from harness.core.verifiers import EvidenceStore
from harness.core.markdown_brain import MarkdownBrain
from harness.core.memory import MissionStore
from harness.core.profile_library import ProfileLibrary
from harness.core.profiler import TargetProfiler
from harness.core.resource_guard import ResourceGuard
from harness.core.runner import ToolRunner
from harness.llm.router import DiscoveredModel, LlamaSwapRouter
from harness.models import Allowlist, AutonomyMode
from harness.policy.audit import AuditLogger
from harness.policy.scope_guard import ScopeGuard
from harness.server.app import create_app


def test_markdown_brain_get_playbook_exists_and_truncates() -> None:
    """Regression test for screenshot error: 'MarkdownBrain' object has no attribute 'get_playbook'."""
    brain = MarkdownBrain()
    text = brain.get_playbook("chat-routing", max_chars=2400)
    assert text
    assert len(text) <= 2420
    assert brain.get_playbook("operator-interview", max_chars=500)
    assert brain.get_playbook("bounty-understanding", max_chars=500)
    assert brain.get_playbook("non-existent-playbook-xyz") == ""


def test_128gb_qwen38_parallel_config_and_autonomous_default() -> None:
    """Verify Qwen3.8 prioritization over Gemma, 2-LLM/4-agent parallel pool, and autonomous default."""
    cfg = load_config()
    assert cfg.mission.default_autonomy_mode == "autonomous"
    assert cfg.llm.roles.orchestrator == "qwen3.8-flash-next-uncensored"
    assert cfg.llm.roles.utility_compactor == "qwen3.8-flash-next-uncensored"
    assert cfg.llm.roles.strix == "qwen3.8-flash-next-uncensored-2"
    assert cfg.llm.roles.shannon == "qwen3.8-flash-next-uncensored-2"
    assert "gemma" not in cfg.llm.roles.utility_compactor.lower()
    assert cfg.llm.max_parallel_llm_instances == 2
    assert cfg.llm.max_parallel_agents == 4
    assert cfg.resource_guard.green_max_concurrency >= 3

    router = LlamaSwapRouter(cfg.llm)
    router._discovered_models = [
        DiscoveredModel(id="qwen3.8-flash-next-uncensored", status="loaded"),
        DiscoveredModel(id="qwen3.8-flash-next-uncensored-2", status="unloaded"),
    ]
    cap = router.get_parallel_capacity()
    assert cap["active_llm_instances"] == 2
    assert cap["max_parallel_agents"] == 4
    assert cap["secondary_available"] is True
    assert router.get_model_for_role("strix") == "qwen3.8-flash-next-uncensored-2"

    # Under ORANGE/RED single-model mode, secondary roles fall back cleanly to primary Qwen3.8
    router.set_single_model_mode(True)
    cap_low = router.get_parallel_capacity()
    assert cap_low["active_llm_instances"] == 1
    assert cap_low["max_parallel_agents"] == 2
    assert router.get_model_for_role("strix") == "qwen3.8-flash-next-uncensored"


@pytest.mark.asyncio
async def test_fetch_bounty_page_spa_headless_fallback() -> None:
    """Client-side JS SPAs (like hack.cert.pl) with empty static HTML fall back to headless DOM render."""
    spa_shell = "<!doctype html><html><head><title>Bug Bounty</title></head><body><div id='root'></div></body></html>"
    rendered_dom = (
        "<html><head><title>mSzyfr - Bug Bounty</title></head>"
        "<body><h1>mSzyfr</h1><p>Nagrody: 300-20000 PLN. Zakres: web app mszyfr.gov.pl. "
        "Remote Code Execution and privilege escalation qualify for financial reward.</p></body></html>"
    )

    class _FakeResp:
        status_code = 200
        headers = {"content-type": "text/html"}
        text = spa_shell
        url = "https://hack.cert.pl/programs/mszyfr/mszyfr/editions/2"

    class _FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, **kwargs):
            return _FakeResp()

    with patch("harness.core.bounty_docs.httpx.AsyncClient", return_value=_FakeClient()), patch(
        "harness.core.bounty_docs._render_spa_dom", new=AsyncMock(return_value=(rendered_dom, ""))
    ):
        res = await fetch_bounty_page("https://hack.cert.pl/programs/mszyfr/mszyfr/editions/2")
    assert res["ok"] is True
    assert res["source"] == "spa_headless"
    assert "mSzyfr" in res["text"]
    assert "20000 PLN" in res["text"]


def test_bounty_understanding_audit_flags_unverified_gaps() -> None:
    """Adopted from hansonkim/agent-skills: explicitly mark missing policy boundaries as Unverified."""
    meta = {
        "bounty_id": "BP-0099",
        "program_name": "Example Program",
        "slug": "example",
        "platform": "Hack.cert.pl",
        "source_url": "https://hack.cert.pl/programs/example",
        "in_scope_targets": [{"asset": "https://app.example.com", "asset_type": "web", "tier": "high", "notes": ""}],
        "out_of_scope_assets": [],
        "qualifying_findings": [],
        "must_not_do": ["Do NOT perform DoS."],
        "test_accounts": [{"email": "tester@example.com", "role": "lite", "password": "", "token": ""}],
        "rate_limits_and_headers": [],
    }
    audit = audit_bounty_understanding(meta, "Basic public text without rate limits or out-of-scope list.")
    assert audit["verified_facts"]
    assert any(g["status"] == "Unverified from provided context" for g in audit["unverified_gaps"])
    assert any(q["id"] == "BQ-AUTH" for q in audit["operator_questions"])

    meta["understanding_audit"] = audit
    md = BountyProgramLibrary.render_markdown(meta)
    assert "## 8. Program Understanding Audit & Open Questions" in md
    assert "Unverified from provided context" in md
    assert "Recommended Offensive Mode" not in md


@pytest.mark.asyncio
async def test_socratic_progressive_interview_one_question_at_a_time_and_handoff(tmp_path: Path) -> None:
    """Progressive Socratic interview asks ONE impact-framed question at a time until converged."""
    cfg = HarnessConfig()
    cfg.paths.tools_root = str(tmp_path / "tools")
    cfg.paths.profiles_repo_dir = str(tmp_path / "vault")
    cfg.paths.profiles_auto_sync = False

    router = LlamaSwapRouter(cfg.llm)
    rg = ResourceGuard(cfg.resource_guard, memory_reader=lambda: (128.0, 64.0, 50.0))
    prof_lib = ProfileLibrary(tmp_path / "profiles", auto_sync=False)
    bounty_lib = BountyProgramLibrary(tmp_path / "bounties", profile_library=prof_lib, router=None)
    agent = OperatorChatAgent(
        config=cfg,
        router=router,
        resource_guard=rg,
        tools_root=tmp_path / "tools",
        profile_library=prof_lib,
        bounty_library=bounty_lib,
    )

    # Bare external web target -> triggers 2 blocking OQs (scope_constraints + objective_verification)
    # Must ask ONLY OQ-001 first (not dump everything at once), even in autonomous mode!
    t1 = await agent.handle_message("/pen-test-app https://example.org", autonomy_mode=AutonomyMode.AUTONOMOUS)
    assert t1.intent == "clarify_mission"
    assert t1.should_start_mission is False
    assert t1.metadata.get("active_oq_id") == "OQ-001"
    assert "Question 1 of 2" in t1.reply
    assert "**Why I'm asking:**" in t1.reply
    assert "**What changes based on your answer:**" in t1.reply

    # Operator answers OQ-001 -> ledger updates, convergence is still 'continue', asks OQ-002
    t2 = await agent.handle_message("No special limits, just exclude /billing", autonomy_mode=AutonomyMode.AUTONOMOUS)
    assert t2.intent == "clarify_mission"
    assert t2.should_start_mission is False
    assert t2.metadata.get("active_oq_id") == "OQ-002"
    assert "Ledger Updated" in t2.reply
    assert "Question 2 of 2" in t2.reply

    # Operator answers OQ-002 -> Convergence Gate passes -> Handoff Contract -> launches mission!
    t3 = await agent.handle_message("Focus on IDOR and API auth bypass", autonomy_mode=AutonomyMode.AUTONOMOUS)
    assert t3.intent == "start_mission"
    assert t3.should_start_mission is True
    assert t3.metadata.get("convergence") == "converged"
    assert "Mission Handoff Contract" in t3.metadata.get("handoff_contract", "")
    assert "CON-002" in t3.metadata.get("handoff_contract", "")


@pytest.mark.asyncio
async def test_phase0_profiler_selective_parallelism(tmp_path: Path) -> None:
    """Phase 0 profiling runs independent read-only probes in parallel when max_parallel > 1."""
    cfg = HarnessConfig()
    store = MissionStore(tmp_path / "mission.db")
    store.create_mission(
        mission_id="m-par",
        target="https://example.com",
        command_type="pen-test-app",
        autonomy_mode="autonomous",
        prompt="test",
    )
    allowlist = Allowlist(
        mission_id="m-par",
        owner_type="own_environment",
        offensive_mode="aggressive",
        written_authorization_ref="test",
        urls=["https://example.com"],
    )
    sg = ScopeGuard(allowlist, AuditLogger(tmp_path / "audit.jsonl"))
    rg = ResourceGuard(cfg.resource_guard, memory_reader=lambda: (128.0, 64.0, 50.0))
    adapters = AdapterRegistry(auto_discover=False)
    active = 0
    peak = 0

    async def _fake_exec(adapter, target, args, timeout_s):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.05)
        active -= 1
        return (0, '{"status": 200}', "", False)

    runner = ToolRunner(
        config=cfg.runner,
        store=store,
        scope_guard=sg,
        adapters=adapters,
        evidence_store=EvidenceStore(tmp_path / "evidence"),
        resource_guard=rg,
        custom_executor=_fake_exec,
    )
    profiler = TargetProfiler(runner=runner, adapters=adapters, store=store)
    step = 0

    def _next():
        nonlocal step
        step += 1
        return step

    profile, steps = await profiler.profile(
        mission_id="m-par",
        target="https://example.com",
        target_kind="url",
        mission_dir=tmp_path,
        next_step=_next,
        max_parallel=3,
    )
    assert steps >= 2
    assert peak >= 2
    assert profile["target"] == "https://example.com"


def test_ui_overhaul_and_skills_autocomplete_endpoint(tmp_path: Path) -> None:
    """Verify /api/skills auto-discovery and cleaned-up UI controls (no offensive mode, allowlist box, or quick buttons)."""
    cfg = HarnessConfig()
    cfg.paths.tools_root = str(tmp_path / "tools")
    cfg.paths.profiles_repo_dir = str(tmp_path / "vault")
    cfg.paths.profiles_auto_sync = False
    app = create_app(cfg)
    client = TestClient(app)

    sk_resp = client.get("/api/skills")
    assert sk_resp.status_code == 200
    sk_data = sk_resp.json()
    cmds = {s["command"] for s in sk_data["skills"]}
    assert "/create-bounty-document" in cmds
    assert "/add-bounty-account" in cmds
    assert "/interview-operator" in cmds
    assert "/pen-test-app" in cmds

    m_resp = client.get("/api/models")
    assert m_resp.status_code == 200
    assert "parallel_capacity" in m_resp.json()

    html_resp = client.get("/")
    assert html_resp.status_code == 200
    body = html_resp.text
    assert 'id="modes-info-modal"' in body
    assert 'id="btn-mode-info"' in body
    assert 'id="slash-menu"' in body
    assert 'data-mode="autonomous" class="active"' in body
    # Removed controls per operator request:
    assert 'id="offensive-mode"' not in body
    assert 'id="retest-offensive-mode"' not in body
    assert 'id="allowlist-cidrs"' not in body
    assert "Ask Host &amp; Tools" not in body
    assert "Discover LAN Devices" not in body
