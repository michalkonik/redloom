"""Tests for the Karpathy Markdown Brain, Live Tool Catalog, LLM-first Planning, and Finding Chaining."""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from harness.adapters.registry import AdapterRegistry
from harness.config import HarnessConfig
from harness.core.bounty_planner import BountyPlanRefiner, parse_bounty_markdown
from harness.core.markdown_brain import (
    MarkdownBrain,
    build_live_tool_catalog,
    format_tool_catalog_for_prompt,
)
from harness.core.memory import MissionStore
from harness.core.planner import HypothesisPlanner
from harness.server.app import create_app


@dataclass
class _FakeResp:
    content: str
    parsed_json: dict[str, Any] | None = None


class _RecordingRouter:
    """Mock LlamaSwapRouter that captures prompts sent to the LLM and returns structured decisions."""

    def __init__(self, responses: list[_FakeResp]) -> None:
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def get_model_for_role(self, role: str) -> str:
        return "mock-local-llm"

    async def chat(self, *, role: str, messages: list[dict[str, str]], **kwargs: Any) -> _FakeResp:
        self.calls.append({"role": role, "messages": messages, "kwargs": kwargs})
        if self._responses:
            return self._responses.pop(0)
        return _FakeResp(content="{}", parsed_json={})


def test_markdown_brain_loads_playbooks_skills_and_hot_reloads(tmp_path: Path):
    # 1. Verify live repo brain loads program.md, all 4 playbooks, and skills
    brain = MarkdownBrain()
    inv = brain.inventory()
    assert inv["program_md"]["exists"] is True
    pb_names = [p["name"] for p in inv["playbooks"]]
    assert "bounty-strategy" in pb_names
    assert "tool-selection" in pb_names
    assert "finding-chaining" in pb_names
    assert "bounty-reporting" in pb_names
    assert len(inv["skills"]) >= 8

    composed = brain.compose_strategy_prompt(workflow="pen-test-app")
    assert "North Star Objective" in composed
    assert "Live Installed Tool" in composed or "Tiered Tool Selection" in composed
    assert "Chaining Patterns" in composed

    # 2. Verify hot-reload when a playbook .md is modified on disk
    (tmp_path / "playbooks").mkdir()
    pb = tmp_path / "playbooks" / "bounty-strategy.md"
    pb.write_text("# Version 1\nFocus on IDOR.", encoding="utf-8")
    custom_brain = MarkdownBrain(repo_root=tmp_path)
    assert "Version 1" in custom_brain.load_playbook("bounty-strategy")

    pb.write_text("# Version 2\nFocus on SSRF and BOLA.", encoding="utf-8")
    # Bump mtime forward explicitly in case filesystem timestamp granularity is coarse
    new_mtime = pb.stat().st_mtime + 2.0
    os.utime(pb, (new_mtime, new_mtime))
    assert "Version 2" in custom_brain.load_playbook("bounty-strategy")


def test_live_tool_catalog_builds_capability_descriptions():
    adapters = AdapterRegistry(auto_discover=False)
    entries = build_live_tool_catalog(adapters, check_availability=False)
    names = {e.name for e in entries}
    assert "http_probe" in names
    assert "auth_fuzz" in names
    # One row per tool: aliases are folded onto the canonical adapter, so the 45-row budget can
    # never be eaten by a dozen spellings of one binary. 'strix' is still addressable -- as an
    # alias of 'strixctl', which is what the runner resolves anyway.
    assert "strixctl" in names
    assert "strix" in {alias for entry in entries for alias in entry.aliases}

    rendered = format_tool_catalog_for_prompt(adapters, target_kind="url", check_availability=False)
    assert "Built-In Probes" in rendered
    assert "Secondary Autonomous Harnesses" in rendered
    assert "auth_fuzz" in rendered
    assert "BOLA/IDOR" in rendered


def test_catalog_states_preconditions_proof_ceiling_and_dead_ends():
    """The orchestrator chooses tools from this text alone, so 'when NOT to call it' is mandatory."""
    adapters = AdapterRegistry(auto_discover=False)
    rendered = format_tool_catalog_for_prompt(adapters, target_kind="url", check_availability=False)

    assert "How to decide" in rendered           # the read-before-choosing rules
    assert "USELESS WHEN:" in rendered           # anti-conditions per tool
    assert "needs first:" in rendered            # preconditions as codes...
    assert "What `needs first` codes mean" in rendered  # ...defined in the same prompt
    assert "proves: nothing directly" in rendered       # evidence-only tools say so out loud
    assert "not certifiable" in rendered                # the dispatch dead ends are disclosed
    assert "accepts:" in rendered                       # flags the tool will not drop

    rows = [ln for ln in rendered.splitlines() if ln.startswith("- `")]
    names = [ln.split("`")[1] for ln in rows]
    # Ranked by what a tool can certify, so truncating at max_tools drops the least certifiable
    # rows (binary noise, evidence-only feeders) instead of the ones that win bounties. The rank is
    # derived from the contracts, so these checks follow the ceilings instead of a hand-kept list.
    tier_a = {ln.split("`")[1] for ln in rows if "proves=TIER_A" in ln}
    assert {"auth_fuzz", "autorize_engine", "oast_daemon", "race_engine", "sqlmap", "surface_intel"} <= tier_a
    assert "proves=TIER_A" in rows[0]  # the strongest certifier is the first row the model reads
    per_section: dict[str, list[int]] = {}
    for entry in build_live_tool_catalog(adapters, check_availability=False):
        per_section.setdefault(entry.category, []).append(entry.relevance)
    assert all(
        a >= b for ranks in per_section.values() for a, b in zip(ranks, ranks[1:])
    ), "relevance must never rise as a section goes on"
    assert names.index("nmap") > names.index("race_engine")  # Tier-B trails Tier-A
    assert "proves=NONE" in rows[-1]                          # the tail is the weakest row


@pytest.mark.asyncio
async def test_llm_first_planner_receives_brain_catalog_bounty_goal_and_chains_findings(tmp_path: Path):
    store = MissionStore(tmp_path)
    store.create_mission(
        mission_id="m-chain",
        prompt="/pen-test-app https://shop.example.com",
        target="https://shop.example.com",
        command_type="pen-test-app",
        autonomy_mode="autonomous",
        max_hours=1.0,
        config={},
    )
    hid = store.add_hypothesis(
        "m-chain",
        title="Verify BOLA on /api/v1/orders",
        component="orders-api",
        layer="auth_fuzz",
        priority=95.0,
        rationale="High-value bounty target",
    )
    hyp = store.list_hypotheses("m-chain")[0]
    adapters = AdapterRegistry(auto_discover=False)

    action_json = {
        "hypothesis_id": hid,
        "component": "orders-api",
        "tool": "auth_fuzz",
        "target": "https://shop.example.com",
        "args": ["--mode", "bola", "--endpoints", "https://shop.example.com/api/v1/orders/42"],
        "expected_signal": "Confirm cross-account order access for HIGH bounty tier",
        "risk_level": "MEDIUM",
        "rationale": "Chaining onto discovered /api/v1/orders endpoint using operator test account.",
    }
    chain_json = {
        "hypotheses": [
            {
                "title": "Check cross-tenant order export on discovered /api/v1/orders/42",
                "layer": "auth_fuzz",
                "component": "orders-export",
                "priority": 97,
                "rationale": "Chain discovered /api/v1/orders endpoint into BOLA proof for 1500 EUR reward tier.",
            }
        ]
    }
    router = _RecordingRouter(
        [
            _FakeResp(content=json.dumps(action_json), parsed_json=action_json),
            _FakeResp(content=json.dumps(chain_json), parsed_json=chain_json),
        ]
    )

    planner = HypothesisPlanner(
        store,
        adapters,
        router=router,
        check_tool_availability=False,
    )

    # 1. Verify plan_next_action feeds Markdown brain, live Tool Catalog, bounty goal, and prior discoveries
    action = await planner.plan_next_action(
        mission_id="m-chain",
        hypothesis=hyp,
        target="https://shop.example.com",
        compiled_context="# Program Context",
        bounty_goal_summary="Bounty BP-0009 (500-3000 EUR): IDOR/BOLA qualifies for High reward.",
        chainable_discoveries=["ENDPOINT: /api/v1/orders/42", "tech: graphql"],
        workflow="pen-test-app",
        target_kind="url",
    )
    assert action.tool == "auth_fuzz"
    assert "--mode" in action.args and "bola" in action.args
    sys_msg = router.calls[0]["messages"][0]["content"]
    user_msg = router.calls[0]["messages"][1]["content"]
    assert "North Star Objective" in sys_msg
    assert "Built-In Probes" in user_msg
    assert "BP-0009" in user_msg
    assert "/api/v1/orders/42" in user_msg

    # 2. Verify synthesize_chaining_followups turns fresh discoveries into high-priority follow-up hypotheses
    chained_ids = await planner.synthesize_chaining_followups(
        "m-chain",
        target="https://shop.example.com",
        source_tool="http_probe",
        discoveries=["ENDPOINT: /api/v1/orders/42", "CANDIDATE: unauthenticated GraphQL introspection"],
        bounty_goal_summary="Bounty BP-0009: IDOR/BOLA qualifies for 1500 EUR",
    )
    assert len(chained_ids) == 1
    all_hyps = store.list_hypotheses("m-chain")
    assert any("Chain from http_probe:" in h["title"] for h in all_hyps)


@pytest.mark.asyncio
async def test_bounty_plan_refiner_llm_tool_selection_ratchet(tmp_path: Path):
    bounty_md = """# [BP-0010] FinPay Bounty
- **Reward Summary:** `200 - 5000 EUR`
## Qualifying Findings
- IDOR / BOLA and SQL Injection
## Must Not Do
- Do NOT perform DoS or resource exhaustion
"""
    ctx = parse_bounty_markdown(bounty_md, filename="BP-0010-finpay.md")
    llm_mutation = {
        "critique_points": ["Boost SQLi and auth_fuzz with targeted tool selections"],
        "improvements_applied": ["Selected sqlmap + arjun on web_sqli and strix secondary harness on auth_fuzz"],
        "priority_adjustments": {"auth_fuzz": 99.0, "web_sqli": 97.0},
        "tool_selections": {"web_sqli": ["sqlmap", "arjun", "http_probe"]},
        "harness_selections": {"auth_fuzz": ["strix"]},
        "rationale_updates": {"auth_fuzz": "Chain discovered endpoints into BOLA verification for max bounty ROI"},
    }
    router = _RecordingRouter(
        [
            _FakeResp(content=json.dumps(llm_mutation), parsed_json=llm_mutation),
            _FakeResp(content=json.dumps(llm_mutation), parsed_json=llm_mutation),
        ]
    )
    refiner = BountyPlanRefiner(router=router)
    plan = await refiner.refine_plan(
        target="https://finpay.example",
        target_kind="url",
        initial_profile={"tech_stack": ["nginx"], "open_ports": [{"port": 443}]},
        bounty_ctx=ctx,
        available_tools={"http_probe", "auth_fuzz", "sqlmap", "arjun", "nuclei", "strix"},
        tool_catalog_text="## Live Accessible Tools\n- `auth_fuzz`: BOLA\n- `sqlmap`: SQLi\n- `strix`: deep exploit",
        mission_dir=tmp_path,
        rounds=3,
    )
    assert plan.rounds_completed == 3
    assert any(r.source == "llm" for r in plan.refinement_log)
    assert "arjun" in plan.selected_tools
    assert "strix" in plan.selected_harnesses
    assert "North Star Objective" in router.calls[0]["messages"][1]["content"]


def test_brain_api_endpoint(tmp_path: Path):
    cfg = HarnessConfig()
    app = create_app(cfg, runtime_dir=tmp_path)
    client = TestClient(app)
    r = client.get("/api/brain")
    assert r.status_code == 200
    data = r.json()
    assert data["brain"]["program_md"]["exists"] is True
    pb_names = [p["name"] for p in data["brain"]["playbooks"]]
    assert "bounty-strategy" in pb_names
    assert "finding-chaining" in pb_names
    assert data["tool_catalog"]["ready_count"] >= 4
