"""50-iteration soak: the bounded deep-assessment loop must honor floor/ceiling,
maintain results.tsv + target_profile.json, enforce breadth, and escalate waves
deterministically when the hypothesis queue drains below the iteration floor."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from harness.adapters.base import ToolAdapter
from harness.config import HarnessConfig
from harness.core.autoresearch import ResultsLedger, TargetProfile
from harness.core.event_log import EventLogger
from harness.core.memory import PlaybookMemoryStore
from harness.core.orchestrator import MissionOrchestrator
from harness.models import Allowlist, AutonomyMode

from tests.test_ratchet_and_rehearsal import simulated_guard


def _lab_executor(hits_after: int = 0):
    async def executor(adapter: ToolAdapter, target: str, args: list[str], timeout_s: float):
        if adapter.name == "http_probe" and "recon" in args:
            return (
                0,
                json.dumps(
                    {
                        "endpoints": [f"{target}/api/data/charts/catalog", f"{target}/login"],
                        "params": ["slug"],
                        "assets": [
                            {
                                "type": "web_endpoint",
                                "identifier": target,
                                "ports": [{"port": 443, "service": "https"}],
                                "tech_stack": ["nextjs", "supabase"],
                            }
                        ],
                    }
                ),
                "",
                False,
            )
        if adapter.name == "nuclei":
            return (
                0,
                json.dumps(
                    {
                        "template-id": "CVE-2026-12345",
                        "matched-at": f"{target}/login",
                        "info": {"name": "Lab Soak CVE", "severity": "medium"},
                    }
                ),
                "",
                False,
            )
        return 0, json.dumps({"endpoints": [], "candidate_findings": []}), "", False

    return executor


@pytest.mark.asyncio
async def test_deep_loop_soak_floor_and_ceiling(tmp_path: Path) -> None:
    cfg = HarnessConfig()
    # Default config is unlimited (runs until bounty earned unless operator sets explicit limits)
    assert cfg.mission.default_max_hours is None and cfg.mission.max_iterations is None
    assert cfg.mission.min_iterations == 50
    cfg.mission.max_iterations = 60  # explicit operator ceiling for bounded soak verification

    playbook = PlaybookMemoryStore(tmp_path / "playbook.db")
    ev = EventLogger(tmp_path / "events.jsonl")
    allow = Allowlist(mission_id="m-soak", urls=["http://127.0.0.1:8081"], max_rps=50.0)
    orch = MissionOrchestrator(
        mission_id="m-soak",
        prompt="/pen-test-app http://127.0.0.1:8081 deep soak",
        target="http://127.0.0.1:8081",
        allowlist=allow,
        config=cfg,
        mission_dir=tmp_path / "m-soak",
        autonomy_mode=AutonomyMode.AUTONOMOUS,
        playbook_store=playbook,
        event_logger=ev,
        custom_executor=_lab_executor(),
        resource_guard=simulated_guard(cfg),
    )

    summary = await orch.run()  # no explicit cap: bounded purely by floor/ceiling config

    # 1. Bounded loop: never below the floor, never above the ceiling.
    assert summary["status"] == "COMPLETE"
    assert cfg.mission.min_iterations <= orch.iterations_counted <= cfg.mission.max_iterations

    # 2. Karpathy ledger: exactly one row per counted iteration, resumable.
    ledger = ResultsLedger(tmp_path / "m-soak" / "results.tsv")
    stats = ledger.stats()
    assert stats["total"] == orch.iterations_counted
    assert stats["keeps"] >= 1

    # 3. Phase-0 profile persisted and enriched (resume marker present).
    assert (tmp_path / "m-soak" / "target_profile.json").exists()
    profile = TargetProfile.load_existing("http://127.0.0.1:8081", tmp_path / "m-soak")
    assert profile is not None and profile.profiled

    # 4. Breadth discipline: for a web target the loop must exercise several distinct
    #    layers, not drill one (each applicable area gets min_tries_per_area tries).
    active_layers = [layer for layer, tries in profile.layer_coverage.items() if tries > 0]
    assert len(active_layers) >= 5
    for layer in ("web_recon", "web_cve", "web_probe"):
        assert profile.layer_coverage[layer] >= cfg.mission.min_tries_per_area

    # 5. The queue must have drained and wave-escalated deterministically at least
    #    once (50+ iterations cannot be served by the seed hypotheses alone).
    assert orch.current_wave >= 2 or stats["waves"] >= 2
