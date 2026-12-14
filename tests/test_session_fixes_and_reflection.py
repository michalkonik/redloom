"""Regression tests for session-log fixes, TOOL_AVOID enforcement, MissionReflector, and profile Mermaid graphs."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from harness.adapters.auth import AuthFuzzAdapter
from harness.adapters.browser import BrowserCrawlerAdapter
from harness.adapters.registry import AdapterRegistry
from harness.adapters.schemathesis_adapter import SchemathesisAdapter
from harness.adapters.web import NucleiAdapter
from harness.core.memory import MissionStore
from harness.core.planner import HypothesisPlanner
from harness.core.profiler import TargetProfiler
from harness.core.reflector import MissionReflector


def _new_store(tmp_path: Path) -> tuple[MissionStore, str]:
    store = MissionStore(tmp_path / "mission.db")
    mid = "m-test-fixes"
    store.create_mission(
        mission_id=mid,
        prompt="/pen-test-app https://app.example.com",
        target="https://app.example.com",
        autonomy_mode="autonomous",
    )
    return store, mid


def test_nuclei_adapter_translates_stealth_flag() -> None:
    adapter = NucleiAdapter()
    cmd, _env = adapter.build_command("https://app.example.com", ["-tags", "kev", "-jsonl", "--stealth"])
    assert "--stealth" not in cmd
    assert "-stealth" not in cmd
    assert "-rl" in cmd
    assert "-c" in cmd
    assert "-u" in cmd


def test_schemathesis_clamps_invalid_mode_and_classifies_rc2() -> None:
    adapter = SchemathesisAdapter()
    cmd, _env = adapter.build_command("https://app.example.com/v1/graphql", ["--mode", "introspection"])
    idx = cmd.index("--mode")
    assert cmd[idx + 1] == "all"

    res = adapter.parse_output(
        target="https://app.example.com/v1/graphql",
        args=["--mode", "introspection"],
        exit_code=2,
        duration_s=0.3,
        stdout="",
        stderr="Usage: schemathesis run [OPTIONS] LOCATION\nError: Invalid value for '--mode': 'introspection' is not one of 'positive', 'negative', 'all'.",
    )
    assert res.error_kind == "SYNTAX_ERR"


def test_browser_crawler_detects_vercel_waf_checkpoint() -> None:
    adapter = BrowserCrawlerAdapter()
    payload = {
        "ok": True,
        "visited_urls": ["https://app.example.com/"],
        "script_urls": ["https://app.example.com/.well-known/vercel/security/static/challenge.v2.min.js"],
        "xhr_requests": [
            {"method": "POST", "url": "https://app.example.com/.well-known/vercel/security/request-challenge", "status": 708},
        ],
        "a11y_summaries": [{"interactive_sample": [{"role": "a", "name": "Website owner? Click here to fix"}]}],
        "stats": {"pages_visited": 1, "links_discovered": 0, "elements_clicked": 0},
    }
    res = adapter.parse_output(
        target="https://app.example.com",
        args=[],
        exit_code=0,
        duration_s=1.2,
        stdout=json.dumps(payload),
        stderr="",
    )
    assert res.error_kind == "RATE_LIMITED"
    assert res.signals.get("waf_challenge_detected") is True
    assert res.signals.get("operator_action_needed") == "import_browser_session"
    assert res.discovered_endpoints == []


def test_auth_fuzz_no_identity_classified_as_auth_required() -> None:
    adapter = AuthFuzzAdapter()
    res = adapter.parse_output(
        target="https://app.example.com",
        args=["--mode", "logic_abuse"],
        exit_code=0,
        duration_s=0.08,
        stdout=json.dumps(
            {
                "endpoints": [],
                "params": [],
                "assets": [],
                "candidate_findings": [],
                "signals": {"mode": "logic_abuse", "logic_abuse_skipped": "no_identity"},
            }
        ),
        stderr="",
    )
    assert res.error_kind == "AUTH_REQUIRED"
    assert "no_identity" in res.summary_text


def test_planner_enforces_tool_avoid_and_adapter_stealth(tmp_path: Path) -> None:
    store, mid = _new_store(tmp_path)
    adapters = AdapterRegistry()
    planner = HypothesisPlanner(store=store, adapters=adapters)

    # Block nuclei and mark WAF_LIMIT
    store.add_constraint(mid, scope_key="*", constraint_type="TOOL_AVOID", pattern="nuclei", remediation="operator blocked nuclei")
    store.add_constraint(mid, scope_key="*", constraint_type="WAF_LIMIT", pattern="vercel", remediation="use stealth")

    hid = store.add_hypothesis(
        mid,
        title="Check known CVEs on web stack",
        component="area-web-cve",
        layer="web_cve",
        priority=90.0,
        rationale="test",
    )
    hyp = [h for h in store.list_hypotheses(mid) if h["id"] == hid][0]

    candidates = planner._variation_candidates(
        hypothesis=hyp,
        target="https://app.example.com",
        past_tries=[],
        lessons=[],
        mission_id=mid,
    )
    assert all(c.tool != "nuclei" for c in candidates)

    action = asyncio.run(
        planner.plan_next_action(
            mission_id=mid,
            hypothesis=hyp,
            target="https://app.example.com",
            compiled_context="",
        )
    )
    assert action.tool != "nuclei"
    # Verify adapter-aware stealth on nuclei directly never emits --stealth
    stealth_args = planner._apply_stealth("nuclei", ["-tags", "kev", "-jsonl"])
    assert "--stealth" not in stealth_args
    assert "-rl" in stealth_args


def test_mission_reflector_llm_and_deterministic_course_correction(tmp_path: Path) -> None:
    store, mid = _new_store(tmp_path)
    art = tmp_path / "step0008_auth_fuzz.log"
    art.write_text('# tool=auth_fuzz\n{"signals": {"logic_abuse_skipped": "no_identity"}}\n', encoding="utf-8")

    hid1 = store.add_hypothesis(mid, title="Irrelevant router scan", component="web-443", layer="web_cve", priority=80.0)
    for step in (1, 2, 3):
        store.record_try(
            mission_id=mid,
            step_num=step,
            hypothesis_id=hid1,
            component="area-auth-logic-abuse",
            tool_name="auth_fuzz",
            command_hash=f"h-{step}",
            args=["--mode", "logic_abuse"],
            duration_s=0.08,
            exit_code=0,
            outcome_class="AUTH_REQUIRED",
            info_gain_score=0.0,
            ratchet_decision="DISCARD",
            lesson_learned="auth_fuzz skipped: no_identity",
            artifact_path=str(art),
            summary={},
        )

    # 1. Offline deterministic audit detects auth deadlock and asks operator once
    det_reflector = MissionReflector(store, router=None)
    should, reason = det_reflector.should_reflect(mission_id=mid, step_num=3, interval_tries=6)
    assert should is True
    assert "AUTH_REQUIRED" in reason

    rep = asyncio.run(
        det_reflector.reflect(
            mission_id=mid,
            step_num=3,
            target="https://app.example.com",
            bounty_goal="Upgrade lite to pro",
            operator_prompt="Test tier escalation",
            trigger_reason=reason,
        )
    )
    assert rep.is_productive is False
    assert rep.issues_detected
    assert "Session Vault" in rep.operator_question

    # 2. LLM-backed audit applies tools_to_avoid, drops irrelevant hypothesis, queues smarter hypothesis
    class FakeRouter:
        async def chat(self, **kwargs):
            return SimpleNamespace(
                parsed_json={
                    "is_productive": False,
                    "assessment": "Auth fuzzing is looping without credentials while nuclei runs irrelevant templates.",
                    "issues_detected": ["No session in vault", "Irrelevant CVE hypothesis queued"],
                    "tools_to_avoid": [{"tool": "nuclei", "reason": "No signal on Next.js app"}],
                    "hypotheses_to_drop": [hid1],
                    "new_hypotheses": [
                        {
                            "title": "Reverse-engineer Next.js chunks with js_reverse",
                            "layer": "web_spa",
                            "component": "reflector-js-reverse",
                            "priority": 115,
                            "rationale": "Static bundle analysis works behind Vercel WAF.",
                        }
                    ],
                    "strategic_lessons": ["Pause auth_fuzz until Account A session is imported."],
                    "operator_question": "Please import Account A session via the Sessions UI.",
                }
            )

    llm_reflector = MissionReflector(store, router=FakeRouter())  # type: ignore[arg-type]
    rep2 = asyncio.run(
        llm_reflector.reflect(
            mission_id=mid,
            step_num=6,
            target="https://app.example.com",
            bounty_goal="Upgrade lite to pro",
            operator_prompt="Test tier escalation",
            trigger_reason="periodic audit",
        )
    )
    assert rep2.used_llm is True
    assert "nuclei" in rep2.tools_blocked
    assert hid1 in rep2.hypotheses_dropped
    assert len(rep2.hypotheses_added) == 1
    assert "Self-Reflection Audit" in rep2.to_chat_markdown()

    # Verify DB state updated
    constraints = store.list_constraints(mid, scope_key="*")
    assert any(c["constraint_type"] == "TOOL_AVOID" and c["pattern"] == "nuclei" for c in constraints)
    hyps_by_id = {h["id"]: h for h in store.list_hypotheses(mid)}
    assert hyps_by_id[hid1]["status"] == "DISCARDED"


def test_target_profile_renders_mermaid_attack_surface_graph() -> None:
    profile = {
        "target": "https://app.example.com",
        "generated_at": "2026-12-14T11:00:00Z",
        "kind": "url",
        "open_ports": [{"port": 443, "service": "https", "version": "Vercel"}],
        "tech_stack": ["nextjs", "vercel-edge"],
        "endpoint_count": 3,
        "endpoint_samples": [
            "https://app.example.com/_next/static/chunks/main.js",
            "https://app.example.com/api/user/profile",
            "https://app.example.com/api/user/tier",
        ],
        "api_graph_routes": [
            {"method": "GET", "path_template": "/api/user/{id}", "auth_required": True},
            {"method": "POST", "path_template": "/api/billing/upgrade", "auth_required": True},
        ],
        "narrative": "Next.js app behind Vercel.",
    }
    md = TargetProfiler._render_markdown(profile)
    assert "## Attack Surface & API Graph" in md
    assert "```mermaid" in md
    assert "flowchart LR" in md
    assert 'GET /api/user/{id} [auth]' in md
    assert 'POST /api/billing/upgrade [auth]' in md


def test_phase0_runs_lightweight_checks_before_deep_profiler() -> None:
    from harness.core.profiler import _recon_actions

    actions = _recon_actions("https://app.example.com", "url")
    tools = [a[0] for a in actions]
    assert tools.index("httpx") < tools.index("deep_profiler")
    assert tools.index("http_probe") < tools.index("deep_profiler")


def test_vault_sync_batches_to_single_daily_commit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import datetime, timezone
    from harness.core.profile_library import ProfileLibrary

    repo = tmp_path / "vault"
    (repo / ".git").mkdir(parents=True)
    (repo / "profiles").mkdir(parents=True)
    lib = ProfileLibrary(repo / "profiles", repo_dir=repo, auto_sync=True)

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    git_calls: list[list[str]] = []

    def fake_run_git(args: list[str], timeout_s: float = 15.0):
        git_calls.append(list(args))
        if args and args[0] == "log" and "--format=%cs" in args:
            return 0, today, ""
        return 0, "", ""

    monkeypatch.setattr(lib, "_run_git", fake_run_git)
    res = lib.sync_to_remote("app-1", "test update")
    assert res["ok"] is True
    assert res["status"] == "deferred_daily_sync"
    # Must NOT have committed or pushed since a commit was already pushed today
    assert not any(c and c[0] in ("commit", "push") for c in git_calls)

