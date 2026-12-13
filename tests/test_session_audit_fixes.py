"""Regression tests for all issues discovered in the live session audit (m-ee5b3886) and live steering."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from harness.adapters.auth import AuthFuzzAdapter
from harness.adapters.registry import AdapterRegistry
from harness.adapters.surface import ApiExhaustionAdapter, SideDoorAdapter, SurfaceIntelAdapter
from harness.adapters.web import NucleiAdapter
from harness.config import HarnessConfig
from harness.core.bounty_planner import parse_bounty_markdown
from harness.core.coverage import CoverageMatrix
from harness.core.learner import LearningRatchet
from harness.core.memory import MissionStore
from harness.models import Allowlist, AutonomyMode, MissionStatus, OutcomeClass, RatchetDecision, StructuredToolResult
from harness.server.app import create_app


def test_auth_fuzz_adapter_normalizes_llm_mode_aliases_and_strips_bad_flags() -> None:
    adapter = AuthFuzzAdapter()
    cmd1, _ = adapter.build_command(
        "https://app.intothecryptoverse.com",
        ["--url", "https://app.intothecryptoverse.com", "--mode", "tier-escalation", "--attempt", "1", "--stealth"],
    )
    assert "--mode" in cmd1
    assert cmd1[cmd1.index("--mode") + 1] == "logic_abuse"
    assert "--url" not in cmd1
    assert cmd1[-1] == "https://app.intothecryptoverse.com"

    cmd2, _ = adapter.build_command(
        "https://app.intothecryptoverse.com",
        ["--target", "https://app.intothecryptoverse.com", "--mode", "mass_assignment", "--test-account", "user@example.com"],
    )
    assert cmd2[cmd2.index("--mode") + 1] == "mass_assign"
    assert "--target" not in cmd2
    assert "--test-account" not in cmd2


def test_tier1_surface_adapters_default_modes_and_aliases() -> None:
    side_cmd, _ = SideDoorAdapter().build_command(
        "https://app.intothecryptoverse.com", ["--url", "https://app.intothecryptoverse.com", "--stealth"]
    )
    assert side_cmd[side_cmd.index("--mode") + 1] == "side_door"
    assert "--url" not in side_cmd

    exh_cmd, _ = ApiExhaustionAdapter().build_command(
        "https://app.intothecryptoverse.com", ["--url", "https://app.intothecryptoverse.com", "--stealth"]
    )
    assert exh_cmd[exh_cmd.index("--mode") + 1] == "exhaustion"

    si_cmd1, _ = SurfaceIntelAdapter().build_command(
        "https://app.intothecryptoverse.com", ["--mode", "origin-bypass", "--stealth"]
    )
    assert si_cmd1[si_cmd1.index("--mode") + 1] == "origin_exposure"

    si_cmd2, _ = SurfaceIntelAdapter().build_command(
        "https://app.intothecryptoverse.com", ["--stealth", "--check-baas-keys"]
    )
    assert si_cmd2[si_cmd2.index("--mode") + 1] == "baas_mining"
    assert "--check-baas-keys" not in si_cmd2


def test_nuclei_adapter_rewrites_deprecated_json_to_jsonl() -> None:
    cmd, _ = NucleiAdapter().build_command(
        "https://app.intothecryptoverse.com",
        ["-u", "https://app.intothecryptoverse.com", "-silent", "-json", "-severity", "critical,high"],
    )
    assert "-jsonl" in cmd
    assert "-json" not in cmd


def test_registry_does_not_hijack_ffuf_arjun_dalfox_onto_httpx_or_http_probe() -> None:
    reg = AdapterRegistry(auto_discover=False)
    assert reg.get("ffuf").name == "ffuf"
    assert reg.get("arjun").name == "arjun"
    assert reg.get("wafw00f").name == "wafw00f"
    assert reg.get("dalfox").name == "dalfox"
    assert reg.get("httpx").name == "httpx"
    assert reg.get("http_probe").name == "http_probe"


@pytest.mark.asyncio
async def test_learner_deduplicates_repeated_endpoints_no_false_signal_gain(tmp_path: Path) -> None:
    store = MissionStore(tmp_path / "mission.db")
    store.create_mission(
        mission_id="m-dedup",
        prompt="test",
        target="https://app.intothecryptoverse.com",
        autonomy_mode="autonomous",
    )
    ratchet = LearningRatchet(store)
    endpoints = [f"https://app.intothecryptoverse.com/api/v1/ep-{i}" for i in range(70)]

    res1 = StructuredToolResult(
        tool_name="http_probe",
        target="https://app.intothecryptoverse.com",
        args=["--mode", "recon"],
        exit_code=0,
        duration_s=0.3,
        discovered_endpoints=endpoints,
        discovered_params=["tier"],
    )
    rep1 = await ratchet.evaluate_and_commit(
        mission_id="m-dedup",
        step_num=1,
        hypothesis_id=None,
        component="area-web-auth",
        command_hash="h1",
        result=res1,
        verified_findings=[],
    )
    assert rep1.outcome_class == OutcomeClass.SIGNAL_GAIN
    assert rep1.ratchet_decision == RatchetDecision.KEEP

    # Second run returning the exact same 70 endpoints must NOT score SIGNAL_GAIN again!
    res2 = StructuredToolResult(
        tool_name="http_probe",
        target="https://app.intothecryptoverse.com",
        args=["--mode", "headers"],
        exit_code=0,
        duration_s=0.2,
        discovered_endpoints=endpoints,
        discovered_params=["tier"],
    )
    rep2 = await ratchet.evaluate_and_commit(
        mission_id="m-dedup",
        step_num=2,
        hypothesis_id=None,
        component="area-web-auth",
        command_hash="h2",
        result=res2,
        verified_findings=[],
    )
    assert rep2.outcome_class == OutcomeClass.NO_SIGNAL
    assert rep2.ratchet_decision == RatchetDecision.DISCARD
    assert rep2.info_gain_score == 0.0


def test_coverage_matrix_marks_host_os_and_lan_shares_not_applicable_for_remote_url(tmp_path: Path) -> None:
    store = MissionStore(tmp_path / "cov.db")
    store.create_mission(
        mission_id="m-cov",
        prompt="test",
        target="https://app.intothecryptoverse.com",
        autonomy_mode="autonomous",
    )
    cov = CoverageMatrix(store)
    cov.initialize(
        "m-cov",
        target_kind="url",
        command_type="pen-test-app",
        evidence={"ports": [{"port": 443, "service": "https"}]},
    )
    rows = {r["area_key"]: r["status"] for r in store.list_coverage_areas("m-cov")}
    assert rows["host-os"] == "NOT_APPLICABLE"
    assert rows["lan-shares"] == "NOT_APPLICABLE"
    assert rows["db-exposure"] == "NOT_APPLICABLE"
    assert rows["auth-logic-abuse"] == "APPLICABLE"
    assert rows["web-recon"] == "APPLICABLE"


def test_parse_bounty_markdown_deduplicates_prohibited_guardrails() -> None:
    md = """# [BP-0004] Bug Bounty Program Brief — Dashboard | ITC
## 4. What the Pen-Test MUST NOT Do (Disqualification & Legal Guardrails)
- Do NOT test hosts outside scope.
- **PROHIBITED:** Do NOT test hosts outside scope.
- **PROHIBITED:** Do NOT publicly disclose findings prior to reporting.
"""
    ctx = parse_bounty_markdown(md, filename="BP-0004-dashboard-itc.md")
    assert len(ctx.must_not_do) == 2
    assert all(not r.startswith("**PROHIBITED:**") for r in ctx.must_not_do)


def test_live_operator_steering_adapts_active_mission_even_without_mission_id(tmp_path: Path) -> None:
    """Corrective chat messages during an ongoing session steer the active mission immediately."""
    cfg = HarnessConfig()
    cfg.paths.tools_root = str(tmp_path / "tools")
    cfg.paths.profiles_repo_dir = str(tmp_path / "vault")
    cfg.paths.profiles_auto_sync = False

    def fake_exec(adapter, target, args, timeout_s):
        return (0, "ok", "", False)

    app = create_app(cfg, custom_executor=fake_exec)
    rt = app.state.runtime

    # Create an active mission directly in runtime (without background task race)
    from harness.core.orchestrator import MissionOrchestrator

    al = Allowlist(
        mission_id="m-live-1",
        owner_type="own_environment",
        written_authorization_ref="operator-chat-turn",
        offensive_mode="aggressive",
        urls=["https://app.intothecryptoverse.com"],
    )
    orch = MissionOrchestrator(
        mission_id="m-live-1",
        prompt="/pen-test-app https://app.intothecryptoverse.com",
        target="https://app.intothecryptoverse.com",
        allowlist=al,
        config=cfg,
        mission_dir=tmp_path / "m-live-1",
        autonomy_mode=AutonomyMode.AUTONOMOUS,
        router=rt.router,
        resource_guard=rt.resource_guard,
        event_logger=rt.event_logger,
        custom_executor=fake_exec,
    )
    orch.status = MissionStatus.RUNNING
    rt.missions["m-live-1"] = orch

    client = TestClient(app)
    # Send corrective message WITHOUT passing mission_id, AND mentioning the target URL
    resp = client.post(
        "/api/chat",
        json={
            "message": "Stop running trivy and nmap on https://app.intothecryptoverse.com — focus on auth_fuzz tier escalation!",
            "autonomy_mode": "autonomous",
            "offensive_mode": "aggressive",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["intent"] == "steer_mission"
    assert data["started_mission"] is False
    assert "Operator correction applied" in data["reply"]
    assert "trivy" in data["reply"]
    assert "nmap" in data["reply"]

    # Verify mission DB actually received top-priority hypothesis + TOOL_AVOID constraints!
    hyps = orch.store.list_hypotheses("m-live-1")
    assert any(h["priority"] >= 120.0 and h["layer"] == "auth_fuzz" and "Operator Correction" in h["title"] for h in hyps)
    constraints = orch.store.list_constraints("m-live-1", scope_key="*")
    avoided = {c["pattern"] for c in constraints if c["constraint_type"] == "TOOL_AVOID"}
    assert "trivy" in avoided
    assert "nmap" in avoided


def test_profile_library_commits_only_on_init_and_end_of_session(tmp_path: Path, monkeypatch) -> None:
    """Prevent GitHub spam: init syncs once, mid-session increments write locally only, session end syncs once."""
    from harness.core.profile_library import ProfileLibrary

    repo_dir = tmp_path / "vault"
    (repo_dir / ".git").mkdir(parents=True)
    lib = ProfileLibrary(repo_dir / "profiles", repo_dir=repo_dir, auto_sync=True)

    sync_calls: list[tuple[str, str]] = []
    monkeypatch.setattr(
        lib,
        "sync_to_remote",
        lambda slug="", reason="": sync_calls.append((slug, reason)) or {"ok": True, "last_sync_status": "synced"},
    )
    # Run background threads synchronously for deterministic assertion
    import threading

    class _SyncThread:
        def __init__(self, target=None, args=(), daemon=True):
            self._t = target
            self._a = args

        def start(self):
            if self._t:
                self._t(*self._a)

    monkeypatch.setattr(threading, "Thread", _SyncThread)

    # 1. Init version -> commits once
    lib.upsert_initial_profile(
        "https://app.intothecryptoverse.com",
        mission_id="m-1",
        profile_dict={"ports": [{"port": 443, "service": "https"}], "tech_stack": ["Next.js"]},
        kind="url",
        bounty_id="BP-0004",
    )
    assert len(sync_calls) == 1

    # 2. Refined plan + 5 mid-session increments -> ZERO remote commits!
    lib.apply_refined_plan("https://app.intothecryptoverse.com", mission_id="m-1", plan_dict={"selected_tools": ["auth_fuzz"]})
    for i in range(5):
        lib.record_increment(
            "https://app.intothecryptoverse.com",
            mission_id="m-1",
            tool_name="http_probe",
            endpoints=[f"https://app.intothecryptoverse.com/api/{i}"],
            kind="url",
            bounty_id="BP-0004",
        )
    assert len(sync_calls) == 1

    # 3. End of session -> commits once more (total = 2)
    lib.commit_session_profile("https://app.intothecryptoverse.com", reason="end of session m-1")
    assert len(sync_calls) == 2

