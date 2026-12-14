"""Regression tests for unlimited-until-bounty loop, UI limit display, and 2026-12-14 session audit fixes."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from harness.adapters.base import ToolAdapter
from harness.adapters.network import NmapAdapter
from harness.adapters.web import HttpProbeAdapter
from harness.config import HarnessConfig
from harness.core.bounty_planner import BountyBriefContext
from harness.core.event_log import EventLogger
from harness.core.learner import LearningRatchet
from harness.core.memory import MissionStore, PlaybookMemoryStore
from harness.core.orchestrator import MissionOrchestrator
from harness.models import Allowlist, AutonomyMode, OutcomeClass, RatchetDecision, StructuredToolResult
from harness.server.app import _parse_explicit_limits, create_app

from tests.test_ratchet_and_rehearsal import simulated_guard


def test_default_config_has_no_time_or_iteration_limits() -> None:
    cfg = HarnessConfig()
    assert cfg.mission.default_max_hours is None
    assert cfg.mission.max_iterations is None
    assert cfg.mission.stop_on_bounty_earned is True


def test_parse_explicit_limits_from_prompt() -> None:
    assert _parse_explicit_limits("Execute BP-0004") == (None, None)
    assert _parse_explicit_limits("Run assessment max 2.5 hours") == (2.5, None)
    assert _parse_explicit_limits("Test app for 30 minutes max 80 iterations") == (0.5, 80)
    assert _parse_explicit_limits("Stop after 120 tries") == (None, 120)


def test_nmap_adapter_extracts_hostname_from_url_target() -> None:
    adapter = NmapAdapter()
    cmd, _env = adapter.build_command("https://app.intothecryptoverse.com", ["-sV", "-Pn", "--top-ports", "100"])
    assert "app.intothecryptoverse.com" in cmd
    assert "https://app.intothecryptoverse.com" not in cmd


def test_http_probe_classifies_vercel_403_checkpoint_as_waf_not_auth() -> None:
    adapter = HttpProbeAdapter()
    stdout = json.dumps(
        {
            "status_code": 403,
            "endpoints": [],
            "params": [],
            "assets": [],
            "candidate_findings": [],
            "signals": {
                "mode": "recon",
                "status_code": 403,
                "title": "Vercel Security Checkpoint",
                "content_type": "text/html; charset=utf-8",
            },
        }
    )
    res = adapter.parse_output(
        target="https://app.intothecryptoverse.com",
        args=["--mode", "recon"],
        exit_code=0,
        duration_s=0.2,
        stdout=stdout,
        stderr="",
    )
    assert res.error_kind == "RATE_LIMITED"
    assert res.signals.get("waf_challenge") is True


def test_http_probe_keeps_plain_401_as_auth_required() -> None:
    adapter = HttpProbeAdapter()
    stdout = json.dumps(
        {
            "status_code": 401,
            "endpoints": [],
            "params": [],
            "assets": [],
            "candidate_findings": [],
            "signals": {"mode": "recon", "status_code": 401, "title": "Unauthorized"},
        }
    )
    res = adapter.parse_output(
        target="https://app.example.com/api/me",
        args=["--mode", "recon"],
        exit_code=0,
        duration_s=0.2,
        stdout=stdout,
        stderr="",
    )
    assert res.error_kind == "AUTH_REQUIRED"
    assert not res.signals.get("waf_challenge")


@pytest.mark.asyncio
async def test_detached_strix_start_is_kept_not_discarded(tmp_path: Path) -> None:
    store = MissionStore(tmp_path / "m-strix")
    store.create_mission(mission_id="m-strix", prompt="test", target="https://example.com")
    ratchet = LearningRatchet(store=store)
    res = StructuredToolResult(
        tool_name="strixctl",
        target="https://example.com",
        args=["start"],
        exit_code=0,
        duration_s=0.15,
        signals={"strix_started": "20261214-091847-12345"},
        summary_text="strixctl started detached run",
    )
    rep = await ratchet.evaluate_and_commit(
        mission_id="m-strix",
        step_num=1,
        hypothesis_id=None,
        component="area-deep-exploitation",
        command_hash="hash-strix-1",
        result=res,
        verified_findings=[],
    )
    assert rep.outcome_class == OutcomeClass.SIGNAL_GAIN
    assert rep.ratchet_decision == RatchetDecision.KEEP
    assert "detached" in rep.lesson_learned.lower()


@pytest.mark.asyncio
async def test_unlimited_loop_continues_past_60_until_bounty_earned(tmp_path: Path) -> None:
    """When no time/iteration limit is set, the harness keeps testing past 60 tries until a bounty is earned."""
    cfg = HarnessConfig()
    cfg.mission.profiling_enabled = False
    cfg.mission.min_iterations = 5
    cfg.mission.global_stagnation_tries = 4
    cfg.mission.max_iterations = None
    cfg.mission.default_max_hours = None

    call_count = 0

    async def executor(adapter: ToolAdapter, target: str, args: list[str], timeout_s: float):
        nonlocal call_count
        call_count += 1
        # Stay silent for 12 calls (past min_iterations=5 and stagnation=4), then yield a TIER_A proof
        if adapter.name == "http_probe" and call_count >= 12:
            return (
                0,
                json.dumps(
                    {
                        "endpoints": [f"{target}/api/admin"],
                        "candidate_findings": [
                            {
                                "verifier_type": "http_auth_bypass_diff",
                                "title": "Unauthorized Pro Tier Escalation",
                                "severity": "CRITICAL",
                                "affected_asset": f"{target}/api/admin",
                                "proof_summary": "Verified unauthorized tier upgrade from lite to pro.",
                                "unauth_status": 200,
                                "leaked_marker": "pro_tier_active",
                                "verified_access": True,
                            }
                        ],
                    }
                ),
                "",
                False,
            )
        return 0, json.dumps({"endpoints": [], "candidate_findings": []}), "", False

    allow = Allowlist(mission_id="m-unlim", urls=["http://127.0.0.1:8089"], max_rps=50.0)
    orch = MissionOrchestrator(
        mission_id="m-unlim",
        prompt="/pen-test-app http://127.0.0.1:8089",
        target="http://127.0.0.1:8089",
        allowlist=allow,
        config=cfg,
        mission_dir=tmp_path / "m-unlim",
        autonomy_mode=AutonomyMode.AUTONOMOUS,
        playbook_store=PlaybookMemoryStore(tmp_path / "pb.db"),
        event_logger=EventLogger(tmp_path / "ev.jsonl"),
        custom_executor=executor,
        resource_guard=simulated_guard(cfg),
    )

    assert orch.max_hours is None
    assert orch.max_iterations is None
    assert orch.get_activity_snapshot()["has_limits"] is False
    assert orch.get_activity_snapshot()["limits_label"] == ""

    summary = await orch.run()
    assert summary["status"] == "COMPLETE"
    assert orch.iterations_counted >= 12
    assert any(f.get("tier") == "TIER_A" for f in summary["findings"])


def test_bounty_accounts_injected_into_runner_env_without_logging(tmp_path: Path) -> None:
    cfg = HarnessConfig()
    allow = Allowlist(mission_id="m-creds", urls=["http://127.0.0.1:8089"], allow_intrusive=True)
    orch = MissionOrchestrator(
        mission_id="m-creds",
        prompt="/pen-test-app http://127.0.0.1:8089",
        target="http://127.0.0.1:8089",
        allowlist=allow,
        config=cfg,
        mission_dir=tmp_path / "m-creds",
        autonomy_mode=AutonomyMode.AUTONOMOUS,
        resource_guard=simulated_guard(cfg),
    )
    ctx = BountyBriefContext(
        bounty_id="BP-9999",
        test_accounts=[
            {"email": "alice@example.com", "password": "secret-a", "token": "tok-a"},
            {"email": "bob@example.com", "password": "secret-b"},
        ],
    )
    orch._sync_bounty_auth_env(ctx)
    assert orch.runner._extra_env_overrides["BH_AUTH_USER_A"] == "alice@example.com"
    assert orch.runner._extra_env_overrides["BH_AUTH_PASS_A"] == "secret-a"
    assert orch.runner._extra_env_overrides["BH_AUTH_TOKEN_A"] == "tok-a"
    assert orch.runner._extra_env_overrides["BH_AUTH_USER_B"] == "bob@example.com"
    assert orch.runner._extra_env_overrides["BH_AUTH_PASS_B"] == "secret-b"


def test_explicit_limits_exposed_in_activity_snapshot_and_ui_html(tmp_path: Path) -> None:
    cfg = HarnessConfig()
    allow = Allowlist(mission_id="m-lim", urls=["http://127.0.0.1:8089"])
    orch = MissionOrchestrator(
        mission_id="m-lim",
        prompt="/pen-test-app http://127.0.0.1:8089",
        target="http://127.0.0.1:8089",
        allowlist=allow,
        config=cfg,
        mission_dir=tmp_path / "m-lim",
        autonomy_mode=AutonomyMode.AUTONOMOUS,
        max_hours=2.0,
        max_iterations=100,
        resource_guard=simulated_guard(cfg),
    )
    snap = orch.get_activity_snapshot()
    assert snap["has_limits"] is True
    assert snap["max_hours"] == 2.0
    assert snap["max_iterations"] == 100
    assert snap["limits_label"] == "2h · 100 iters"

    html = (Path(__file__).resolve().parent.parent / "harness" / "server" / "static" / "index.html").read_text(encoding="utf-8")
    assert 'id="activity-limits"' in html
    assert 'id="limit-max-hours"' in html
    assert 'id="limit-max-iters"' in html
