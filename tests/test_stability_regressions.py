"""Regression tests for real-world stability fixes (RAM thrashing, reasoning JSON, CLI flags, diagnostics)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from harness.adapters.web import HttpProbeAdapter, NucleiAdapter, SqlmapAdapter
from harness.adapters.base import GenericCliAdapter
from harness.config import HarnessConfig, LLMConfig, ResourceGuardConfig
from harness.core.event_log import EventCategory, EventLogger
from harness.core.host_doctor import HostDoctor
from harness.core.resource_guard import ResourceGuard
from harness.core.startup_diagnostics import StartupDiagnosticsAnalyzer
from harness.llm.router import LlamaSwapRouter


def test_host_doctor_never_picks_evicting_gemma_model() -> None:
    detected = [
        {
            "provider": "llama-swap",
            "base_url": "http://127.0.0.1:8080/v1",
            "models": [
                "bielik-11b",
                "gemma-4-26b-a4b",
                "gemma-4-26b-a4b-pool",
                "deepseek-v4.1-flash-tp4",
            ],
            "model_details": [
                {"id": "bielik-11b", "description": "Polish model. Unloads everything else."},
                {"id": "gemma-4-26b-a4b", "description": "Starts in ~20 s. Unloads everything else."},
                {"id": "gemma-4-26b-a4b-pool", "description": "Group pedro with flash-unc on 0+1."},
                {"id": "deepseek-v4.1-flash-tp4", "description": "Flagship uncensored model. Group pedro."},
            ],
            "reachable": True,
        }
    ]
    rec = HostDoctor.calibrate_config_for_host(60.5, detected)
    assert rec["llm"]["primary_model"] == "deepseek-v4.1-flash-tp4"
    # DeepSeek-V4.1-Flash-TP4 is exclusive: utility must stay on the primary (one loaded instance),
    # never a co-grouped Gemma pool that would force a model reload/evict.
    assert rec["llm"]["utility_model"] == "deepseek-v4.1-flash-tp4"

    # When NO pool model exists, must fall back to primary_model instead of evicting gemma-4-26b-a4b!
    detected_no_pool = [
        {
            "provider": "llama-swap",
            "base_url": "http://127.0.0.1:8080/v1",
            "models": ["gemma-4-26b-a4b", "deepseek-v4.1-flash-tp4"],
            "model_details": [
                {"id": "gemma-4-26b-a4b", "description": "Unloads everything else."},
                {"id": "deepseek-v4.1-flash-tp4", "description": "Flagship uncensored model."},
            ],
            "reachable": True,
        }
    ]
    rec2 = HostDoctor.calibrate_config_for_host(60.5, detected_no_pool)
    assert rec2["llm"]["utility_model"] == "deepseek-v4.1-flash-tp4"


@pytest.mark.asyncio
async def test_router_avoids_evicting_utility_model_and_handles_reasoning_content(tmp_path: Path) -> None:
    ev = EventLogger(tmp_path / "events.jsonl")
    seen_bodies: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"id": "gemma-4-26b-a4b", "description": "Unloads everything else."},
                        {"id": "deepseek-v4.1-flash-tp4", "description": "Flagship uncensored."},
                    ]
                },
            )
        body = json.loads(request.content.decode("utf-8"))
        seen_bodies.append(body)
        # First call simulates reasoning model exhausting max_tokens inside reasoning_content!
        if len(seen_bodies) == 1:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "finish_reason": "length",
                            "message": {
                                "content": "",
                                "reasoning_content": "Thinking about security assessment steps...",
                            },
                        }
                    ]
                },
            )
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"content": '{"tool": "nuclei", "args": ["-tags", "kev"]}'},
                    }
                ]
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://127.0.0.1:8080/v1") as client:
        cfg = LLMConfig()
        cfg.roles.utility_compactor = "gemma-4-26b-a4b"
        router = LlamaSwapRouter(cfg, http_client=client, event_logger=ev)
        await router.discover_models()

        # Must avoid evicting gemma-4-26b-a4b and route to orchestrator instead
        assert router.get_model_for_role("utility_compactor") == "deepseek-v4.1-flash-tp4"
        assert any(e["event_code"] == "LLM_EVICTING_MODEL_AVOIDED" for e in ev.read_events())

        # Structured JSON call recovers from empty content + finish_reason=length
        resp = await router.chat(
            role="orchestrator",
            messages=[{"role": "user", "content": "plan next step"}],
            json_schema={"type": "object", "title": "Plan"},
            max_tokens=450,
        )
        assert seen_bodies[0].get("chat_template_kwargs") == {"enable_thinking": False}
        assert seen_bodies[0]["max_tokens"] >= 1024
        assert resp.parsed_json == {"tool": "nuclei", "args": ["-tags", "kev"]}


@pytest.mark.asyncio
async def test_resource_guard_hysteresis_prevents_immediate_single_model_flip_flop() -> None:
    mem = {"val": (60.5, 4.0, 93.4)}  # RED under the explicit watermarks below
    single_flags: list[bool] = []
    guard = ResourceGuard(
        ResourceGuardConfig(
            green_min_available_gb=12.0,
            yellow_min_available_gb=8.0,
            orange_min_available_gb=6.0,
            recovery_cooldown_s=120.0,
            recovery_hysteresis_gb=4.0,
        ),
        memory_reader=lambda: mem["val"],
        on_single_model_mode=lambda enabled: single_flags.append(enabled),
    )

    await guard.check_and_enforce()
    assert single_flags[-1] is True

    # Brief recovery to 14 GB (GREEN, but below 12+4=16 GB hysteresis & inside 120s cooldown)
    mem["val"] = (60.5, 14.0, 76.8)
    await guard.check_and_enforce()
    # Must NOT have disabled single_model_mode!
    assert single_flags[-1] is True


def test_tool_adapters_pass_required_target_flags() -> None:
    nuc_cmd, _ = NucleiAdapter().build_command("https://example.local", ["-tags", "kev", "-jsonl"])
    assert "-u" in nuc_cmd and "https://example.local" in nuc_cmd

    probe_cmd, _ = HttpProbeAdapter().build_command("https://example.local", ["--mode", "recon"])
    assert "-m" in probe_cmd and "harness.tools.http_probe" in probe_cmd

    sql_cmd, _ = SqlmapAdapter().build_command("https://example.local/?id=1", ["--level=1"])
    assert "-u" in sql_cmd and "--batch" in sql_cmd


def test_startup_diagnostics_ignores_cli_oneshot_runs_for_unclean_shutdown(tmp_path: Path) -> None:
    ev_file = tmp_path / "events.jsonl"
    cli_run = EventLogger(ev_file, run_id="run-cli-oneshot")
    cli_run.info(EventCategory.STARTUP, "SETUP_COMPLETE", "Setup finished")
    # Note: one-shot CLI never emitted RUN_STARTED

    next_run = EventLogger(ev_file, run_id="run-server-next")
    report = StartupDiagnosticsAnalyzer(next_run, HarnessConfig()).analyze_previous_run()
    assert report.previous_run_clean_shutdown is True
    assert report.critical_count == 0


def test_ui_html_exposes_live_activity_bar_and_artifact_viewer() -> None:
    html = (Path(__file__).resolve().parent.parent / "harness/server/static/index.html").read_text(encoding="utf-8")
    assert 'id="activity-bar"' in html
    assert 'id="activity-phase"' in html
    assert 'id="ws-badge"' in html
    assert 'id="artifact-modal"' in html
    assert 'id="detected-target-pill"' in html
    assert 'id="target-input"' not in html


def test_chat_target_extraction_from_natural_language() -> None:
    from harness.core.chat_agent import extract_target_from_text

    t1, _, _, urls1 = extract_target_from_text("Please audit https://app.example.local/login for auth bypass")
    assert t1 == "https://app.example.local/login" and urls1 == ["https://app.example.local/login"]

    t2, cidrs2, _, _ = extract_target_from_text("Scan my router subnet 192.168.50.0/24")
    assert t2 == "192.168.50.0/24" and cidrs2 == ["192.168.50.0/24"]

    t3, _, hosts3, _ = extract_target_from_text("Target device 192.168.0.42 now")
    assert t3 == "192.168.0.42" and "192.168.0.42" in hosts3


@pytest.mark.asyncio
async def test_flexible_chat_qa_discovery_and_auto_mission_start(tmp_path: Path) -> None:
    import yaml
    from harness.server.app import create_app

    cfg = HarnessConfig()
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(cfg.model_dump(), sort_keys=False), encoding="utf-8")

    def mock_llm(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "deepseek-v4.1-flash-tp4"}]})
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "content": "You have 35 tools installed on Linux with loopback-only UI and ScopeGuard active."
                        },
                    }
                ]
            },
        )

    async def fast_exec(adapter, target, args, timeout_s):
        return 0, json.dumps({"endpoints": [f"{target}/health"], "candidate_findings": []}), "", False

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_llm), base_url="http://127.0.0.1:8080/v1")
    router = LlamaSwapRouter(cfg.llm, http_client=mock_client)
    app = create_app(cfg, config_file=cfg_file, runtime_dir=tmp_path / "rt", router=router, custom_executor=fast_exec)

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8787") as client:
            # 1. Free-form question about host/tools/permissions works with NO target box!
            r_qa = await client.post(
                "/api/chat",
                json={"message": "What tools, host specs, and permissions do you have?"},
            )
            assert r_qa.status_code == 200
            qa_data = r_qa.json()
            assert qa_data["intent"] == "question"
            assert qa_data["started_mission"] is False
            assert len(qa_data["reply"]) > 10

            # 2. Mentioning a target directly in chat auto-detects it and launches a mission!
            r_go = await client.post(
                "/api/chat",
                json={
                    "message": "/pen-test-app http://127.0.0.1:8081 check auth",
                    "autonomy_mode": "autonomous",
                },
            )
            assert r_go.status_code == 200
            go_data = r_go.json()
            # Socratic pre-mission interview holds the launch until the operator answers
            # the first blocking question (intentional: runs even in autonomous mode).
            assert go_data["intent"] == "clarify_mission"
            assert go_data["started_mission"] is False
            assert go_data["detected_target"] == "http://127.0.0.1:8081"

            r_ans = await client.post(
                "/api/chat",
                json={
                    "message": "broad full-surface assessment, proof = verified findings with evidence",
                    "autonomy_mode": "autonomous",
                },
            )
            assert r_ans.status_code == 200
            ans_data = r_ans.json()
            assert ans_data["intent"] == "start_mission"
            assert ans_data["started_mission"] is True
            assert ans_data["detected_target"] == "http://127.0.0.1:8081"
            assert ans_data["mission_id"]

            # Stop the auto-started mission explicitly so lifespan shutdown does not
            # have to wait for the deep assessment loop to wind down.
            r_stop = await client.post(f"/api/missions/{ans_data['mission_id']}/stop")
            assert r_stop.status_code == 200

    await mock_client.aclose()


@pytest.mark.asyncio
async def test_live_mode_switch_unblocks_pending_interactive_approval(tmp_path: Path) -> None:
    import asyncio
    from harness.core.gate import ApprovalGate
    from harness.core.memory import MissionStore
    from harness.models import ApprovalStatus, AutonomyMode, PlannedAction, RiskLevel

    store = MissionStore(tmp_path / "m-live-mode")
    store.create_mission(
        mission_id="m-live-mode",
        prompt="test",
        target="http://127.0.0.1:8081",
        autonomy_mode="interactive",
    )
    hid = store.add_hypothesis("m-live-mode", title="h1", component="web", layer="web_recon")
    gate = ApprovalGate(store, "m-live-mode", initial_mode=AutonomyMode.INTERACTIVE)

    # 1. LOW-risk action blocks in interactive mode, then immediately unblocks on switch -> semi-autonomous
    low_action = PlannedAction(
        hypothesis_id=hid,
        component="web",
        tool="http_probe",
        target="http://127.0.0.1:8081",
        args=["--mode", "recon"],
        risk_level=RiskLevel.LOW,
    )
    waiter_task = asyncio.create_task(gate.check_or_request(low_action, wait_timeout_s=5.0))
    await asyncio.sleep(0.05)
    assert not waiter_task.done()

    auto_resolved = gate.set_mode(AutonomyMode.SEMI_AUTONOMOUS)
    assert len(auto_resolved) == 1
    res = await waiter_task
    assert res.decision == ApprovalStatus.APPROVED

    # 2. INTRUSIVE action blocks in semi-autonomous mode, then immediately unblocks on switch -> autonomous
    intrusive_action = PlannedAction(
        hypothesis_id=hid,
        component="web",
        tool="sqlmap",
        target="http://127.0.0.1:8081",
        args=["--level=1"],
        risk_level=RiskLevel.INTRUSIVE,
    )
    waiter_task2 = asyncio.create_task(gate.check_or_request(intrusive_action, wait_timeout_s=5.0))
    await asyncio.sleep(0.05)
    assert not waiter_task2.done()

    auto_resolved2 = gate.set_mode(AutonomyMode.AUTONOMOUS)
    assert len(auto_resolved2) == 1
    res2 = await waiter_task2
    assert res2.decision == ApprovalStatus.APPROVED




@pytest.mark.asyncio
async def test_stagnation_escalation_cap_terminates_degenerate_mission(tmp_path: Path) -> None:
    """Livelock guard: with degenerate (always-empty) tool output the stagnation
    watchdog escalates at most `max_stagnation_escalations` times and then reports —
    it must NOT spin escalate->reset->stagnate forever below the iteration floor."""
    from harness.core.memory import PlaybookMemoryStore
    from harness.core.orchestrator import MissionOrchestrator
    from harness.models import Allowlist, AutonomyMode

    cfg = HarnessConfig()
    cfg.mission.profiling_enabled = False  # focus the test on the main loop watchdog

    async def empty_executor(adapter, target: str, args: list[str], timeout_s: float):
        return 0, json.dumps({"endpoints": [], "candidate_findings": []}), "", False

    guard = ResourceGuard(ResourceGuardConfig(), memory_reader=lambda: (60.0, 30.0, 50.0))

    async def mock_llm(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "deepseek-v4.1-flash-tp4"}]})
        return httpx.Response(
            200,
            json={"choices": [{"finish_reason": "stop", "message": {"content": "no new ideas to add"}}]},
        )

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_llm), base_url="http://127.0.0.1:8080/v1")
    router = LlamaSwapRouter(cfg.llm, http_client=mock_client)
    allow = Allowlist(mission_id="m-livelock", urls=["http://127.0.0.1:8081"], max_rps=50.0)
    orch = MissionOrchestrator(
        mission_id="m-livelock",
        prompt="/pen-test-app http://127.0.0.1:8081 degenerate-output mission",
        target="http://127.0.0.1:8081",
        allowlist=allow,
        config=cfg,
        mission_dir=tmp_path / "m-livelock",
        autonomy_mode=AutonomyMode.AUTONOMOUS,
        playbook_store=PlaybookMemoryStore(tmp_path / "pb-livelock.db"),
        event_logger=EventLogger(tmp_path / "events.jsonl"),
        custom_executor=empty_executor,
        resource_guard=guard,
        router=router,
    )
    try:
        summary = await orch.run()  # no max_steps: termination must come from the cap
    finally:
        await mock_client.aclose()
    assert summary["status"] == "COMPLETE"
    # Bounded tries: seed backlog + (cap+1) stagnation windows of global_stagnation_tries each.
    tries = orch.store.list_tries("m-livelock")
    assert len(tries) <= 200, f"mission did not terminate promptly ({len(tries)} tries)"
    cap_events = EventLogger(tmp_path / "events.jsonl").read_events(min_severity="WARNING")
    assert any(e["event_code"] == "STAGNATION_ESCALATION_LIMIT" for e in cap_events)


def test_parser_false_positive_regressions_for_commix_and_dalfox() -> None:
    commix = GenericCliAdapter("commix", binary_name="commix")
    banner_stdout = (
        "Automated All-in-One OS Command Injection Exploitation Tool\n"
        "[warning] Target URL content is not stable. If no dynamic nor injectable parameter is detected...\n"
        "[critical] No parameter(s) found for testing in the provided data. Re-run with '--crawl=2'.\n"
    )
    commix_result = commix.parse_output(
        target="https://target.test", args=[], exit_code=1, duration_s=1.0,
        stdout=banner_stdout, stderr="",
    )
    assert commix_result.candidate_findings == []

    dalfox = GenericCliAdapter("dalfox", binary_name="dalfox")
    reflection_only = json.dumps(
        [{"type": "R", "inject_type": "inJS-none(3)", "param": "", "payload": "alert(1)",
          "data": "https://target.test/alert(1)?=", "cwe": "CWE-79"}]
    )
    reflection_result = dalfox.parse_output(
        target="https://target.test", args=[], exit_code=0, duration_s=1.0,
        stdout=reflection_only, stderr="",
    )
    assert reflection_result.candidate_findings == []

    verified_and_reflected = json.dumps(
        [{"type": "R", "param": "q", "payload": "x", "data": "https://target.test/?q=x"},
         {"type": "V", "param": "q", "payload": "x", "data": "https://target.test/?q=x",
          "cwe": "CWE-79", "severity": "High"}]
    )
    verified_result = dalfox.parse_output(
        target="https://target.test", args=[], exit_code=0, duration_s=1.0,
        stdout=verified_and_reflected, stderr="",
    )
    assert len(verified_result.candidate_findings) == 1
    assert verified_result.candidate_findings[0]["title"].startswith("dalfox V")
