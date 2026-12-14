"""Tests for structured EventLogger and StartupDiagnosticsAnalyzer config proposals."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest
import yaml
from fastapi.testclient import TestClient

from harness.config import HarnessConfig, load_config
from harness.core.event_log import EventCategory, EventLogger
from harness.core.memory import PlaybookMemoryStore
from harness.core.orchestrator import MissionOrchestrator
from harness.core.startup_diagnostics import (
    StartupDiagnosticsAnalyzer,
    apply_config_proposal,
)
from harness.models import Allowlist, AutonomyMode
from harness.server.app import create_app


def test_startup_diagnostics_detects_previous_ram_and_llm_errors_and_proposes_config(
    tmp_path: Path,
) -> None:
    events_file = tmp_path / "events.jsonl"

    # Simulate Run 1: experiences RAM RED OOM, LLM timeout, context overflow, refusals, and crashes without RUN_STOPPED
    run1 = EventLogger(events_file, run_id="run-prev-001")
    run1.mark_run_started({"mode": "autonomous"})
    run1.warning(EventCategory.RAM, "RAM_YELLOW_PRESSURE", "RAM dropped below 12 GB")
    run1.error(EventCategory.RAM, "RAM_ORANGE_PRESSURE", "RAM dropped below 8 GB")
    run1.critical(EventCategory.RAM, "RAM_CHILD_TERMINATED", "Killed strix container")
    run1.critical(EventCategory.RAM, "RAM_RED_OOM_PAUSE", "Emergency OOM pause")
    run1.error(EventCategory.LLM, "LLM_TIMEOUT", "llama-swap timed out after 120s")
    run1.error(EventCategory.LLM, "LLM_CONTEXT_OVERFLOW", "Prompt exceeded n_ctx")
    run1.warning(
        EventCategory.LLM,
        "LLM_REFUSAL_FALLBACK",
        "Refused on stride_gpt",
        details={"role": "stride_gpt", "refused_model": "gemma-4-26b-a4b-pool"},
    )
    run1.warning(
        EventCategory.LLM,
        "LLM_REFUSAL_FALLBACK",
        "Refused again on stride_gpt",
        details={"role": "stride_gpt", "refused_model": "gemma-4-26b-a4b-pool"},
    )
    # Deliberately omit run1.mark_run_stopped() to simulate crash/OOM kill

    # Simulate Run 2 startup!
    cfg = HarnessConfig()
    cfg.llm.roles.stride_gpt = "gemma-4-26b-a4b-pool"
    # The utility_compactor proposal fires only when the assigned utility model differs
    # from the uncensored fallback; drift in the shipped defaults left this fixture stale.
    cfg.llm.roles.utility_compactor = "gemma-4-26b-a4b-pool"
    run2 = EventLogger(events_file, run_id="run-curr-002")
    analyzer = StartupDiagnosticsAnalyzer(run2, cfg)
    report = analyzer.analyze_previous_run()

    assert report.previous_run_id == "run-prev-001"
    assert report.previous_run_clean_shutdown is False
    assert report.needs_attention is True
    assert report.critical_count >= 3

    proposed_paths = {p.config_path for p in report.proposals}
    assert "resource_guard.green_min_available_gb" in proposed_paths
    assert "resource_guard.green_max_concurrency" in proposed_paths
    assert "llm.roles.utility_compactor" in proposed_paths
    assert "runner.docker_mem_limit" in proposed_paths
    assert "llm.timeout_s" in proposed_paths
    assert "llm.max_context_ratio" in proposed_paths
    assert "llm.roles.stride_gpt" in proposed_paths

    # Verify CLI banner formatting
    banner = report.format_cli_banner()
    assert "run-prev-001" in banner
    assert "llm.timeout_s" in banner

    # Verify safe apply with backup!
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(cfg.model_dump(), sort_keys=False), encoding="utf-8")
    timeout_prop = next(p for p in report.proposals if p.config_path == "llm.timeout_s")
    backup_path, updated_raw = apply_config_proposal(
        cfg_file,
        timeout_prop.config_path,
        timeout_prop.proposed_value,
        event_logger=run2,
    )
    assert backup_path.exists()
    reloaded = load_config(cfg_file)
    assert reloaded.llm.timeout_s == timeout_prop.proposed_value
    assert updated_raw["llm"]["timeout_s"] == 240.0


def test_startup_diagnostics_clean_previous_run(tmp_path: Path) -> None:
    events_file = tmp_path / "events.jsonl"
    run1 = EventLogger(events_file, run_id="run-clean-001")
    run1.mark_run_started()
    run1.info(EventCategory.ORCHESTRATOR, "MISSION_COMPLETE", "All done")
    run1.mark_run_stopped()

    run2 = EventLogger(events_file, run_id="run-clean-002")
    report = StartupDiagnosticsAnalyzer(run2, HarnessConfig()).analyze_previous_run()
    assert report.previous_run_clean_shutdown is True
    assert report.needs_attention is False
    assert report.proposals == []


@pytest.mark.parametrize(
    ("action", "failure", "status"),
    [
        ("start", None, 200),
        ("start", ValueError("Invalid request"), 400),
        ("capture", LookupError("internal detail"), 404),
        ("capture", RuntimeError("internal detail"), 500),
        ("cancel", RuntimeError("internal detail"), 500),
    ],
)
def test_assisted_login_logs_only_request_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, action: str, failure: Exception | None, status: int
) -> None:
    app = create_app(HarnessConfig(), runtime_dir=tmp_path)
    runtime = app.state.runtime
    monkeypatch.setattr(
        runtime.session_broker, action, Mock(return_value={"status": "browser_open"}, side_effect=failure)
    )
    request = {"mission_id": "m-test", "target_url": "https://example.test/?state=private-value"}
    with TestClient(app) as client:
        response = client.post(f"/api/sessions/assisted-login/{action}", json=request)

    assert response.status_code == status
    assert "internal detail" not in response.text
    event, = [
        event for event in runtime.event_logger.read_events() if event["event_code"] == "ASSISTED_LOGIN_REQUEST"
    ]
    assert event["mission_id"] == "m-test"
    assert event["details"] == {"action": action, "status_code": status}
    assert event["severity"] == ("WARNING" if status >= 400 else "INFO")
    assert "private-value" not in str(event)
    assert "internal detail" not in str(event)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stop_reason", "expected_status", "expected_reason"),
    [("", "COMPLETE", "step_limit"), ("operator_stop", "STOPPED", "operator_stop")],
)
async def test_mission_records_termination_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stop_reason: str, expected_status: str, expected_reason: str
) -> None:
    logger = EventLogger(tmp_path / "events.jsonl")
    on_ui_event = AsyncMock()
    mission = MissionOrchestrator(
        mission_id="m-test",
        prompt="test",
        target="https://example.test/",
        allowlist=Allowlist(mission_id="m-test", urls=["https://example.test/"]),
        config=HarnessConfig(),
        mission_dir=tmp_path / "mission",
        autonomy_mode=AutonomyMode.INTERACTIVE,
        playbook_store=PlaybookMemoryStore(tmp_path / "playbook.db"),
        event_logger=logger,
        on_ui_event=on_ui_event,
    )
    monkeypatch.setattr(mission, "_phase0_profile_and_cover", AsyncMock())
    if stop_reason:
        mission.stop(reason=stop_reason)
        mission.stop(reason="server_shutdown")
    result = await mission._run_loop(max_steps=0, max_seconds=None)

    assert result["status"] == expected_status
    assert result["termination_reason"] == expected_reason
    event, = [event for event in logger.read_events() if event["event_code"] == "MISSION_COMPLETE"]
    assert event["details"]["termination_reason"] == expected_reason
    assert event["details"]["iterations"] == 0
    completion, = [call.args[1] for call in on_ui_event.await_args_list if call.args[0] == "mission_complete"]
    assert completion["termination_reason"] == expected_reason
