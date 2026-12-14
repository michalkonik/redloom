"""Regression tests for:
1. Direct post-mission Q&A ("what are the 7 findings and did he earn the bounty reward?") without re-running tools.
2. False-positive fixes in side_door_probe (SPA soft-404), TestSSLAdapter (not offered OK), and DeterministicVerifier (INFO).
3. Deep Profiler secondary harness (architecture + package/library versions + OSV.dev known-CVE lookup).
4. Complete Tool & Complex AI Sub-Harness Catalog + Interactive Attack Types Catalog & UI endpoints.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from harness.adapters.network import TestSSLAdapter
from harness.config import HarnessConfig
from harness.core.attack_catalog import build_enriched_tool_catalog, build_live_attack_catalog
from harness.core.chat_agent import OperatorChatAgent
from harness.core.resource_guard import ResourceGuard
from harness.core.verifiers import DeterministicVerifier
from harness.llm.router import LlamaSwapRouter
from harness.models import StructuredToolResult
from harness.server.app import create_app
from harness.tools.deep_profiler import _extract_from_body, _extract_from_headers, _lookup_osv_cves
from harness.tools.tier1_surface import mode_side_door


def test_post_mission_findings_question_answers_directly_without_running_tools(tmp_path: Path) -> None:
    cfg = HarnessConfig()
    router = LlamaSwapRouter(cfg.llm)
    rg = ResourceGuard(cfg.resource_guard)
    tool_invocations: list[str] = []

    async def _fake_exec(cmd, env, timeout_s, on_hb):
        tool_invocations.append(" ".join(cmd))
        return 0, "{}", "", 0.01, False

    agent = OperatorChatAgent(
        config=cfg,
        router=router,
        resource_guard=rg,
        tools_root=tmp_path,
        custom_executor=_fake_exec,
    )
    agent.last_detected_target = "https://komunikator.narodowy.gov.pl"

    mission_info = {
        "mission_id": "m-42d806f1",
        "target": "https://komunikator.narodowy.gov.pl",
        "status": "COMPLETE",
        "bounty_id": "BP-0005",
        "tries_count": 60,
        "keep_count": 8,
        "findings_count": 2,
        "tier_a_count": 0,
        "tier_b_count": 2,
        "bounty_reports_created": [],
        "bounty_reward_qualified": False,
        "findings": [
            {
                "tier": "TIER_B",
                "severity": "MEDIUM",
                "title": "Sample exposure finding",
                "cve_cwe": "CWE-284",
                "affected_asset": "https://komunikator.narodowy.gov.pl/admin",
                "proof_summary": "Verified exposure.",
            },
            {
                "tier": "TIER_B",
                "severity": "HIGH",
                "title": "Sample TLS finding",
                "cve_cwe": "CWE-327",
                "affected_asset": "https://komunikator.narodowy.gov.pl",
                "proof_summary": "Deprecated TLS 1.0.",
            },
        ],
        "tools_used": {"http_probe": 30, "nuclei": 6, "httpx": 8},
        "report_md_path": "/tmp/m-42d806f1/reports/report.md",
    }

    turn = asyncio.run(
        agent.handle_message(
            "What are the 7 findings he highlighted and did he earn the bounty reward?",
            active_mission=mission_info,
        )
    )

    assert turn.intent == "question"
    assert turn.should_start_mission is False
    assert turn.tool_runs == []
    assert tool_invocations == []
    assert "NO — bounty reward NOT earned yet" in turn.reply
    assert "Sample exposure finding" in turn.reply
    assert "m-42d806f1" in turn.reply


def test_testssl_adapter_ignores_not_offered_and_not_vulnerable_ok_lines() -> None:
    adapter = TestSSLAdapter()
    safe_stdout = """
 SSLv2      not offered (OK)
 SSLv3      not offered (OK)
 TLS 1      not offered
 TLS 1.1    not offered
 TLS 1.2    offered (OK)
 TLS 1.3    offered (OK): final
 Heartbleed (CVE-2014-0160)                not vulnerable (OK), no heartbeat extension
 POODLE, SSL (CVE-2014-3566)               not vulnerable (OK)
"""
    res_safe = adapter.parse_output(
        target="https://komunikator.narodowy.gov.pl",
        args=["--fast"],
        exit_code=0,
        duration_s=1.2,
        stdout=safe_stdout,
        stderr="",
    )
    assert res_safe.candidate_findings == []

    vuln_stdout = " SSLv3      offered (NOT ok)\n Heartbleed (CVE-2014-0160)   VULNERABLE (NOT ok)\n"
    res_vuln = adapter.parse_output(
        target="https://legacy.example.com",
        args=["--fast"],
        exit_code=0,
        duration_s=1.2,
        stdout=vuln_stdout,
        stderr="",
    )
    titles = [c["title"] for c in res_vuln.candidate_findings]
    assert any("POODLE" in t for t in titles)
    assert any("Heartbleed" in t for t in titles)


def test_verifier_does_not_promote_info_findings_to_tier_b() -> None:
    verifier = DeterministicVerifier()
    res = StructuredToolResult(
        tool_name="nuclei",
        target="https://example.com",
        args=[],
        exit_code=0,
        duration_s=1.0,
        candidate_findings=[
            {
                "verifier_type": "cve_kev_match",
                "template_id": "azure-domain-tenant",
                "cve_cwe": "azure-domain-tenant",
                "title": "Microsoft Entra ID Tenant ID - Detect",
                "severity": "INFO",
                "affected_asset": "https://example.com",
                "proof_summary": "Informational tenant detection.",
            }
        ],
    )
    assert verifier.verify_result(res) == []


def test_side_door_probe_filters_spa_soft404_catch_all() -> None:
    spa_html = "<!doctype html><html><head><title>mSzyfr</title></head><body><div id='matrixchat'></div></body></html>"

    class _FakeResp:
        def __init__(self, url: str) -> None:
            self.status_code = 200
            self.headers = {"content-type": "text/html"}
            self.content = spa_html.encode("utf-8")
            self.text = spa_html
            self.url = url

    class _FakeClient:
        def get(self, url: str, **_kw: Any) -> _FakeResp:
            return _FakeResp(url)

    out = mode_side_door("https://komunikator.narodowy.gov.pl", _FakeClient(), timeout_s=5.0)
    assert out["candidate_findings"] == []
    assert "spa_soft404_baseline" in out["signals"]


def test_deep_profiler_extracts_packages_and_maps_osv_cves() -> None:
    pkgs: dict[tuple[str, str, str], dict[str, Any]] = {}
    arch: set[str] = set()
    smaps: list[str] = []

    _extract_from_headers({"server": "nginx/1.24.0", "x-powered-by": "Express"}, pkgs, arch)
    _extract_from_body(
        "https://app.example.com/bundle.js",
        '/*! jQuery v3.4.1 */ const ver = "matrix-js-sdk 28.0.0"; // sourceMappingURL=bundle.js.map',
        pkgs,
        arch,
        smaps,
    )
    pkg_list = list(pkgs.values())
    names = {(p["name"], p["version"]) for p in pkg_list}
    assert ("nginx", "1.24.0") in names
    assert ("jquery", "3.4.1") in names
    assert ("matrix-js-sdk", "28.0.0") in names

    fake_client = MagicMock()
    batch_resp = MagicMock(status_code=200)
    batch_resp.json.return_value = {"results": [{"vulns": [{"id": "GHSA-test-0001"}]}, {"vulns": []}]}
    vuln_resp = MagicMock(status_code=200)
    vuln_resp.json.return_value = {
        "id": "GHSA-test-0001",
        "aliases": ["CVE-2020-11022"],
        "summary": "jQuery XSS in htmlPrefilter",
        "database_specific": {"severity": "HIGH"},
        "affected": [{"ranges": [{"events": [{"fixed": "3.5.0"}]}]}],
    }
    fake_client.post.return_value = batch_resp
    fake_client.get.return_value = vuln_resp

    cves = _lookup_osv_cves([p for p in pkg_list if p["ecosystem"] == "npm"], fake_client)
    assert len(cves) == 1
    assert cves[0]["id"] == "CVE-2020-11022"
    assert cves[0]["severity"] == "HIGH"
    assert "dalfox" in cves[0]["recommended_tools"]


def test_attack_catalog_and_ui_endpoints_expose_harnesses_and_live_highlighting(tmp_path: Path) -> None:
    tools = build_enriched_tool_catalog(
        tools_root=tmp_path,
        installed_set={"nuclei", "httpx", "strix"},
        active_tool="deep_profiler",
        planned_tools={"strix", "nuclei"},
        completed_tools={"httpx"},
    )
    harnesses = [t for t in tools if t["is_ai_harness"]]
    assert len(harnesses) >= 5
    assert all(h["specialization"] for h in harnesses)
    dp = next(t for t in tools if t["tool"] == "deep_profiler")
    assert dp["status"] == "RUNNING"
    strix_entry = next(t for t in tools if t["tool"] == "strix")
    assert strix_entry["status"] == "PLANNED"

    attacks = build_live_attack_catalog(
        tools_catalog=tools,
        active_tool="deep_profiler",
        planned_layers={"web_cve", "deep_exploit"},
        completed_tools={"httpx"},
    )
    assert len(attacks) >= 18
    prof_atk = next(a for a in attacks if a["id"] == "deep_profiling_cve")
    assert prof_atk["status"] == "RUNNING"
    cve_atk = next(a for a in attacks if a["id"] == "known_cve_scanning")
    assert cve_atk["status"] == "RUNNING"  # deep_profiler also maps to known_cve_scanning
    multi_atk = next(a for a in attacks if a["id"] == "multi_agent_deep_assessment")
    assert multi_atk["status"] == "PLANNED"

    cfg = HarnessConfig()
    app = create_app(config=cfg, runtime_dir=tmp_path)
    with TestClient(app) as client:
        r_arch = client.get("/api/architecture")
        assert r_arch.status_code == 200
        body = r_arch.json()
        assert len(body["tools"]) >= 25
        assert len(body["attack_types"]) >= 18
        assert any(t["is_ai_harness"] and t["specialization"] for t in body["tools"])

        r_atk = client.get("/api/attacks")
        assert r_atk.status_code == 200
        assert len(r_atk.json()["attack_types"]) >= 18

        r_ui = client.get("/")
        assert r_ui.status_code == 200
        assert "Attack Types" in r_ui.text
        # UI redesign moved Attack Types into the Workspace tab as a sub-panel.
        assert "ws-sub-attacks" in r_ui.text
