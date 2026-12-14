"""Tests for inner recovery loop, Keep/Discard learning ratchet, pause/resume, and full lab dress rehearsals."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from harness.adapters.base import ToolAdapter
from harness.config import HarnessConfig
from harness.core.event_log import EventLogger
from harness.core.memory import PlaybookMemoryStore, anonymize_text
from harness.core.orchestrator import MissionOrchestrator
from harness.core.resource_guard import ResourceGuard
from harness.models import Allowlist, ApprovalStatus, AutonomyMode, PlannedAction, RiskLevel


def simulated_guard(cfg: HarnessConfig) -> ResourceGuard:
    """Deterministic host memory for dress rehearsals (real rigs may run local LLMs loaded)."""
    return ResourceGuard(cfg.resource_guard, memory_reader=lambda: (64.0, 40.0, 37.5))


def test_playbook_anonymizer_strips_ips_urls_and_emails() -> None:
    raw = "Found admin on http://192.168.1.1:8080/login (host 10.0.0.5) owned by admin@company.example"
    cleaned = anonymize_text(raw)
    assert "192.168.1.1" not in cleaned
    assert "10.0.0.5" not in cleaned
    assert "admin@company.example" not in cleaned
    assert "<URL>" in cleaned and "<IP>" in cleaned and "<EMAIL>" in cleaned


@pytest.mark.asyncio
async def test_inner_runner_syntax_repair_waf_stealth_and_anti_loop(tmp_path: Path) -> None:
    cfg = HarnessConfig()
    cfg.mission.compaction_interval_tries = 2
    # Rehearsal wants FULL coverage (Tier A + Tier B): disable the bounty-hunter
    # "stop once a Tier-A proof is earned" watchdog (default True for real bounty runs).
    cfg.mission.stop_on_bounty_earned = False
    ev = EventLogger(tmp_path / "events.jsonl")
    calls: list[tuple[str, list[str]]] = []

    async def mock_executor(adapter: ToolAdapter, target: str, args: list[str], timeout_s: float):
        calls.append((adapter.name, list(args)))
        # First call simulates SYNTAX_ERR -> runner repairs --invalid-flag once!
        if "--invalid-flag" in args:
            return 2, "", "error: unrecognized option '--invalid-flag'", False
        # First WAF call triggers 429 -> runner switches to stealth args (-rl 5 -c 2)!
        if adapter.name == "nuclei" and "-rl" not in args:
            return 1, "", "HTTP 429 Too Many Requests - WAF detected", False
        return 0, json.dumps({"template-id": "CVE-2025-10001", "matched-at": target, "info": {"name": "Lab CVE", "severity": "high"}}), "", False

    allow = Allowlist(mission_id="m-recover", urls=["http://127.0.0.1:8081"], max_rps=50.0)
    orch = MissionOrchestrator(
        mission_id="m-recover",
        prompt="/pen-test-app http://127.0.0.1:8081",
        target="http://127.0.0.1:8081",
        allowlist=allow,
        config=cfg,
        mission_dir=tmp_path / "m-recover",
        autonomy_mode=AutonomyMode.AUTONOMOUS,
        event_logger=ev,
        custom_executor=mock_executor,
        resource_guard=simulated_guard(cfg),
    )
    # Phase-0 profiling path skips template seeding; this low-level test targets
    # hypothesis #1 directly, so seed the templates explicitly.
    orch.planner.seed_initial_hypotheses(
        "m-recover", command_type="pen-test-app", target="http://127.0.0.1:8081"
    )

    # 1. Test SYNTAX_ERR auto-repair + WAF stealth auto-switch in one execute()
    act = PlannedAction(
        hypothesis_id=1,
        component="web-cve",
        tool="nuclei",
        target="http://127.0.0.1:8081",
        args=["--invalid-flag", "-tags", "kev"],
        risk_level=RiskLevel.LOW,
    )
    res, cmd_hash, special = await orch.runner.execute("m-recover", 1, act)
    assert special is None
    assert res.exit_code == 0
    assert len(calls) == 3  # 1) syntax err -> 2) WAF 429 -> 3) stealth success!
    assert "-rl" in calls[-1][1]

    # Commit the try so anti-loop sees the command_hash
    verified = orch.verifier.verify_result(res, hypothesis_id=1)
    await orch.learner.evaluate_and_commit(
        mission_id="m-recover",
        step_num=1,
        hypothesis_id=1,
        component="web-cve",
        command_hash=cmd_hash,
        result=res,
        verified_findings=verified,
    )

    # 2. Re-running exact same final command MUST be blocked by anti-loop!
    dup_act = PlannedAction(
        hypothesis_id=1,
        component="web-cve",
        tool="nuclei",
        target="http://127.0.0.1:8081",
        args=calls[-1][1],
        risk_level=RiskLevel.LOW,
    )
    _, _, special2 = await orch.runner.execute("m-recover", 2, dup_act)
    assert special2 == "DUPLICATE_TRY"


@pytest.mark.asyncio
async def test_autonomous_and_interactive_lab_dress_rehearsal(tmp_path: Path) -> None:
    cfg = HarnessConfig()
    cfg.mission.compaction_interval_tries = 2
    # Rehearsal wants FULL coverage (Tier A + Tier B): disable the bounty-hunter
    # "stop once a Tier-A proof is earned" watchdog (default True for real bounty runs).
    cfg.mission.stop_on_bounty_earned = False
    playbook = PlaybookMemoryStore(tmp_path / "playbook_memory.db")
    ev = EventLogger(tmp_path / "events.jsonl")

    async def lab_executor(adapter: ToolAdapter, target: str, args: list[str], timeout_s: float):
        if adapter.name == "http_probe" and "recon" in args:
            return (
                0,
                json.dumps(
                    {
                        "endpoints": [f"{target}/api/admin", f"{target}/api/items?id=1"],
                        "params": ["id"],
                        "assets": [{"type": "web_endpoint", "identifier": f"{target}/api/admin", "ports": [{"port": 8081, "service": "http"}], "tech_stack": ["flask"]}],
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
                        "template-id": "CVE-2024-55555",
                        "matched-at": f"{target}/api/admin",
                        "info": {"name": "Exposed Admin CVE", "severity": "high"},
                    }
                ),
                "",
                False,
            )
        if adapter.name == "http_probe" and "auth_diff" in args:
            return (
                0,
                json.dumps(
                    {
                        "candidate_findings": [
                            {
                                "verifier_type": "http_auth_bypass_diff",
                                "title": "Unauthenticated Access to /api/admin",
                                "severity": "CRITICAL",
                                "cve_cwe": "CWE-287",
                                "affected_asset": f"{target}/api/admin",
                                "unauth_status": 200,
                                "leaked_marker": "ADMIN_PANEL_OK",
                                "proof_summary": "Unauthenticated GET /api/admin returned HTTP 200 with ADMIN_PANEL_OK.",
                            }
                        ]
                    }
                ),
                "",
                False,
            )
        return 0, json.dumps({"endpoints": [], "candidate_findings": []}), "", False

    # --- A. AUTONOMOUS DRESS REHEARSAL ---
    allow = Allowlist(mission_id="m-auto-lab", urls=["http://127.0.0.1:8081"], max_rps=50.0)
    orch_auto = MissionOrchestrator(
        mission_id="m-auto-lab",
        prompt="/pen-test-app http://127.0.0.1:8081 find unauthorized access and CVEs",
        target="http://127.0.0.1:8081",
        allowlist=allow,
        config=cfg,
        mission_dir=tmp_path / "m-auto-lab",
        autonomy_mode=AutonomyMode.AUTONOMOUS,
        playbook_store=playbook,
        event_logger=ev,
        custom_executor=lab_executor,
        resource_guard=simulated_guard(cfg),
    )
    summary = await orch_auto.run(max_steps=8)  # 9 seeded hypotheses (incl. angle 2.1 auth_fuzz) before auth-diff depth
    assert summary["status"] == "COMPLETE"
    assert len(summary["findings"]) >= 2  # Tier A auth bypass + Tier B CVE!
    tiers = {f["tier"] for f in summary["findings"]}
    assert "TIER_A" in tiers and "TIER_B" in tiers

    # Verify tries.jsonl, SHA256SUMS, audit chain, checkpoints, playbook priors, and reports
    assert (tmp_path / "m-auto-lab" / "tries.jsonl").exists()
    ok_sha, sha_errs = orch_auto.evidence_store.verify_all()
    assert ok_sha is True and sha_errs == []
    assert orch_auto.audit.verify_chain() is True
    assert orch_auto.store.count_checkpoints("m-auto-lab") >= 1
    assert len(playbook.query_priors()) >= 1
    assert Path(summary["report_paths"]["markdown"]).exists()
    sarif_obj = json.loads(Path(summary["report_paths"]["sarif"]).read_text(encoding="utf-8"))
    assert sarif_obj["version"] == "2.1.0"
    assert len(sarif_obj["runs"][0]["results"]) >= 2

    # --- B. INTERACTIVE DRESS REHEARSAL (Approval Cards enforced on every step!) ---
    approvals_seen: list[dict] = []

    async def on_ui(ev_type: str, payload: dict) -> None:
        if ev_type == "approval_requested":
            approvals_seen.append(payload)
            # Approve step 1, skip step 2
            dec = ApprovalStatus.APPROVED if len(approvals_seen) == 1 else ApprovalStatus.SKIPPED
            asyncio.get_running_loop().call_soon(orch_inter.gate.resolve, payload["approval_id"], dec)

    allow2 = Allowlist(mission_id="m-inter-lab", urls=["http://127.0.0.1:8081"], max_rps=50.0)
    orch_inter = MissionOrchestrator(
        mission_id="m-inter-lab",
        prompt="/pen-test-app http://127.0.0.1:8081 interactive walkthrough",
        target="http://127.0.0.1:8081",
        allowlist=allow2,
        config=cfg,
        mission_dir=tmp_path / "m-inter-lab",
        autonomy_mode=AutonomyMode.INTERACTIVE,
        event_logger=ev,
        custom_executor=lab_executor,
        on_ui_event=on_ui,
        resource_guard=simulated_guard(cfg),
    )
    inter_summary = await orch_inter.run(max_steps=1)
    assert len(approvals_seen) >= 1
    assert inter_summary["status"] == "COMPLETE"

    # --- C. PAUSE -> RESUME CHECKPOINT RESTORE ---
    orch_inter.pause()
    assert orch_inter.status.value == "PAUSED"
    ckpt = orch_inter.store.get_latest_checkpoint("m-inter-lab")
    assert ckpt is not None
    orch_inter.resume()
    assert orch_inter.status.value == "RUNNING"
