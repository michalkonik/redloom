"""Tests for the pre-execution Karpathy planning ratchet & qualifying bounty report vaulting."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from harness.config import HarnessConfig
from harness.core.bounty_docs import BountyProgramLibrary
from harness.core.bounty_planner import (
    BountyPlanRefiner,
    build_bounty_context,
    parse_bounty_markdown,
    score_assessment_plan,
)
from harness.core.bounty_reports import BountyReportLibrary, assess_finding_qualification
from harness.core.orchestrator import MissionOrchestrator
from harness.core.profile_library import ProfileLibrary
from harness.models import Allowlist, AutonomyMode
from harness.server.app import create_app


SAMPLE_BOUNTY_MD = """# [BP-0007] Acme Commerce Bug Bounty

- **Platform:** `YesWeHack`
- **Program URL:** <https://yeswehack.com/programs/acme-commerce>
- **Reward Summary:** `100 - 3000 EUR`

## 1. In-Scope Targets
- `https://app.acme.example`
- `https://api.acme.example`

## 2. Out of Scope Assets
- `https://blog.acme.example`

## 3. Qualifying Findings & Financial Rewards
| Severity | Reward | Examples |
|---|---|---|
| Critical | 1500 - 3000 EUR | RCE, SQL Injection, Authentication Bypass |
| High | 500 - 1500 EUR | IDOR / BOLA, Privilege Escalation, SSRF |
| Medium | 150 - 500 EUR | Stored XSS, CSRF on sensitive actions |

- IDOR / Broken Object Level Authorization (BOLA)
- SQL Injection and Authentication Bypass
- Remote Code Execution (RCE) and SSRF

## 4. Non-Qualifying Vulnerabilities
- Clickjacking on non-sensitive pages
- Missing security headers without demonstrated impact
- Self-XSS

## 5. Must Not Do (Disqualification & Legal Guardrails)
- Do NOT perform Denial of Service (DoS / DDoS) or resource exhaustion tests
- Do NOT perform social engineering or phishing against employees
- Respect rate limit: 5 req/s

## 6. Test Accounts (Operator-Provided)
| Role | Username | Target Asset |
|---|---|---|
| lite | tester@acme.example | https://app.acme.example |
"""


def test_parse_bounty_markdown_and_karpathy_planning_ratchet(tmp_path: Path):
    ctx = parse_bounty_markdown(SAMPLE_BOUNTY_MD, filename="BP-0007-acme.md")
    assert ctx.bounty_id == "BP-0007"
    assert ctx.program_name == "Acme Commerce Bug Bounty"
    assert "https://app.acme.example" in ctx.in_scope_targets
    assert "https://blog.acme.example" in ctx.out_of_scope_targets
    assert len(ctx.qualifying_findings) >= 3
    assert len(ctx.must_not_do) >= 2
    assert len(ctx.test_accounts) == 1
    assert ctx.max_rps_hint == 5.0

    refiner = BountyPlanRefiner(router=None)
    import asyncio

    plan = asyncio.run(
        refiner.refine_plan(
            target="https://app.acme.example",
            target_kind="url",
            initial_profile={"tech_stack": ["nginx", "graphql"], "open_ports": [{"port": 443}], "waf": "Cloudflare"},
            bounty_ctx=ctx,
            available_tools={"http_probe", "httpx", "auth_fuzz", "surface_exposure", "nuclei", "sqlmap", "strix"},
            profile_id="BP-0007-APP-01",
            mission_dir=tmp_path,
            rounds=3,
        )
    )
    assert plan.rounds_completed == 3
    assert plan.best_score >= 80.0
    assert (tmp_path / "plan_results.tsv").exists()
    tsv_lines = (tmp_path / "plan_results.tsv").read_text(encoding="utf-8").strip().splitlines()
    assert len(tsv_lines) == 4  # header + 3 planning rounds

    # Policy exclusions strictly enforced: DoS bans api_exhaustion, social engineering bans account_takeover
    excluded_names = {e["layer"] for e in plan.excluded_layers}
    assert "api_exhaustion" in excluded_names
    assert "account_takeover" in excluded_names
    assert all(item["layer"] not in excluded_names for item in plan.prioritized_layers)

    # Test account + qualifying BOLA/IDOR should put auth_fuzz at top priority
    assert plan.prioritized_layers[0]["layer"] == "auth_fuzz"
    assert "strix" in plan.selected_harnesses
    assert "Karpathy" in plan.to_markdown()


def test_bounty_qualification_and_report_vault_sync(tmp_path: Path):
    # Setup bare remote + local vault repo
    bare = tmp_path / "remote.git"
    subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
    vault = tmp_path / "vault"
    vault.mkdir()
    subprocess.run(["git", "init", "-b", "main", str(vault)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(vault), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(vault), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(vault), "remote", "add", "origin", str(bare)], check=True)
    (vault / "README.md").write_text("# Vault\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(vault), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(vault), "commit", "-m", "init"], check=True)
    subprocess.run(["git", "-C", str(vault), "push", "-u", "origin", "main"], check=True)

    prof_lib = ProfileLibrary(tmp_path / "local_prof", repo_dir=vault, auto_sync=True)
    rpt_lib = BountyReportLibrary(tmp_path / "local_rpt", profile_library=prof_lib)
    ctx = parse_bounty_markdown(SAMPLE_BOUNTY_MD, filename="BP-0007-acme.md")

    # 1. Qualifying HIGH IDOR finding
    idor_finding = {
        "title": "Broken Object Level Authorization (IDOR) on /api/v1/orders/{id}",
        "severity": "HIGH",
        "tier": "TIER_A",
        "verifier_type": "auth_bola_oracle",
        "affected_asset": "https://app.acme.example/api/v1/orders/1002",
        "proof_summary": "Authenticated account A retrieved account B order record (HTTP 200 with foreign PII).",
        "reproduction_cmd": "auth_fuzz --target https://app.acme.example/api/v1/orders/1002",
    }
    import asyncio

    res = asyncio.run(
        rpt_lib.create_finding_report(
            finding=idor_finding,
            bounty_ctx=ctx,
            mission_id="m-test123",
            profile_id="BP-0007-APP-01",
            tool_name="auth_fuzz",
            tool_args=["--target", "https://app.acme.example"],
            only_if_qualifies=True,
            sync_remote=True,
        )
    )
    assert res["created"] is True
    assert res["verdict"]["status"] == "QUALIFIES"
    assert "500 - 1500 EUR" in res["verdict"]["estimated_reward_tier"]
    assert res["git_sync"]["ok"] is True
    rpt = res["report"]
    assert rpt["report_id"] == "BP-0007-RPT-01"
    assert Path(rpt["md_path"]).exists()
    assert "## 2. Why This Finding Qualifies for a Bounty Reward" in rpt["markdown"]

    # Verify pushed to bare remote
    log_out = subprocess.run(["git", "--git-dir", str(bare), "log", "main", "--oneline", "-n", "3"], capture_output=True, text=True, check=True)
    assert "BP-0007-RPT-01" in log_out.stdout

    # 2. Non-qualifying Clickjacking finding should be rejected
    clickjack_finding = {
        "title": "Clickjacking on marketing page",
        "severity": "LOW",
        "tier": "TIER_B",
        "verifier_type": "header_check",
        "affected_asset": "https://app.acme.example/about",
        "proof_summary": "Missing X-Frame-Options header allows clickjacking.",
    }
    verdict_cj = assess_finding_qualification(clickjack_finding, ctx)
    assert verdict_cj.qualifies is False
    assert verdict_cj.status == "EXCLUDED"

    # 3. Out-of-scope asset should be rejected
    oos_finding = {
        "title": "SQL Injection on blog search",
        "severity": "CRITICAL",
        "tier": "TIER_A",
        "verifier_type": "sqli_oracle",
        "affected_asset": "https://blog.acme.example/search?q=1",
        "proof_summary": "SQL error observed.",
    }
    verdict_oos = assess_finding_qualification(oos_finding, ctx)
    assert verdict_oos.qualifies is False
    assert verdict_oos.scope_verified is False


@pytest.mark.asyncio
async def test_orchestrator_end_to_end_intake_profile_plan_and_report(tmp_path: Path):
    cfg = HarnessConfig()
    cfg.mission.profiling_iterations = 1
    cfg.mission.planning_iterations = 3
    cfg.mission.min_iterations = 2
    cfg.mission.max_iterations = 3

    prof_lib = ProfileLibrary(tmp_path / "profiles", auto_sync=False)
    bounty_lib = BountyProgramLibrary(tmp_path / "bounties", profile_library=prof_lib)
    rpt_lib = BountyReportLibrary(tmp_path / "reports", profile_library=prof_lib)

    call_log: list[str] = []

    async def fake_exec(adapter, target: str, args: list[str], timeout_s: float):
        call_log.append(adapter.name)
        return (
            0,
            '{"status": 200, "server": "nginx", "tech_stack": ["nginx", "graphql"], "endpoints": ["/api/v1/orders", "/graphql"]}',
            "",
            False,
        )

    allowlist = Allowlist(
        mission_id="m-e2e-bounty",
        written_authorization_ref="bounty-BP-0007",
        urls=["https://app.acme.example"],
    )
    orch = MissionOrchestrator(
        mission_id="m-e2e-bounty",
        prompt="/pen-test-app https://app.acme.example",
        target="https://app.acme.example",
        allowlist=allowlist,
        config=cfg,
        mission_dir=tmp_path / "mission",
        autonomy_mode=AutonomyMode.AUTONOMOUS,
        custom_executor=fake_exec,
        profile_library=prof_lib,
        bounty_library=bounty_lib,
        bounty_report_library=rpt_lib,
        operator_attachments=[{"filename": "BP-0007-acme.md", "content": SAMPLE_BOUNTY_MD}],
    )

    # Out-of-scope host from attached .md must be enforced in allowlist BEFORE probing
    assert "blog.acme.example" in orch.allowlist.excluded_hosts

    res = await orch.run(max_steps=3)
    assert res["assessment_plan"] is not None
    assert res["assessment_plan"]["rounds_completed"] == 3
    assert (tmp_path / "mission" / "assessment_plan.md").exists()
    assert (tmp_path / "mission" / "plan_results.tsv").exists()
    # Initial .md profile created and linked to BP-0007
    prof = prof_lib.get_profile("https://app.acme.example")
    assert prof is not None
    assert prof["bounty_id"] == "BP-0007"
    assert prof["refined_plan_rounds"] == 3


def test_reports_api_endpoints(tmp_path: Path):
    cfg = HarnessConfig()
    app = create_app(cfg, runtime_dir=tmp_path)
    rt = app.state.runtime
    ctx = parse_bounty_markdown(SAMPLE_BOUNTY_MD, filename="BP-0007-acme.md")
    import asyncio

    asyncio.run(
        rt.bounty_report_library.create_finding_report(
            finding={
                "title": "SSRF in webhook tester",
                "severity": "HIGH",
                "tier": "TIER_A",
                "verifier_type": "ssrf_oob",
                "affected_asset": "https://api.acme.example/webhooks/test",
                "proof_summary": "Server fetched internal metadata endpoint.",
            },
            bounty_ctx=ctx,
            mission_id="m-api1",
            profile_id="BP-0007-APP-01",
            tool_name="http_probe",
            sync_remote=False,
        )
    )

    client = TestClient(app)
    r_list = client.get("/api/reports")
    assert r_list.status_code == 200
    reports = r_list.json()["reports"]
    assert len(reports) == 1
    rid = reports[0]["report_id"]
    assert rid == "BP-0007-RPT-01"

    r_get = client.get(f"/api/reports/{rid}")
    assert r_get.status_code == 200
    assert "Why This Finding Qualifies for a Bounty Reward" in r_get.json()["report"]["markdown"]

    r_raw = client.get(f"/api/reports/{rid}/raw")
    assert r_raw.status_code == 200
    assert "SSRF in webhook tester" in r_raw.text
