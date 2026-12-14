"""Tests for structured EventLogger and StartupDiagnosticsAnalyzer config proposals."""

from __future__ import annotations

from pathlib import Path

import yaml

from harness.config import HarnessConfig, load_config
from harness.core.event_log import EventCategory, EventLogger
from harness.core.startup_diagnostics import (
    StartupDiagnosticsAnalyzer,
    apply_config_proposal,
)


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
