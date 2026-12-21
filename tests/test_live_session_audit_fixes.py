"""Regression tests for all issues observed in live Allegro Sandbox session (m-2da65acb)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from harness.adapters.base import GenericCliAdapter, ToolAdapter
from harness.adapters.browser import BrowserCrawlerAdapter
from harness.adapters.network import NmapAdapter
from harness.adapters.registry import AdapterRegistry
from harness.adapters.web import HttpProbeAdapter, ReconWebAdapter
from harness.config import LLMConfig, ResourceGuardConfig, RunnerConfig
from harness.core.autoresearch import TargetProfile
from harness.core.bounty_planner import build_bounty_context
from harness.core.learner import LearningRatchet
from harness.core.memory import MissionStore
from harness.core.redaction import REDACTED, redact_cli_args, redact_secrets_in_text
from harness.core.reflector import MissionReflector
from harness.core.resource_guard import ResourceGuard
from harness.core.runner import ToolRunner
from harness.core.verifiers import EvidenceStore
from harness.llm.router import LlamaSwapRouter
from harness.models import Allowlist, OutcomeClass, PlannedAction, RiskLevel, StructuredToolResult
from harness.policy.scope_guard import AuditLogger, ScopeGuard
from harness.tools import http_probe


def test_classify_error_detects_http2_429_and_datadome() -> None:
    curl_429 = (
        "HTTP/2 429 \r\n"
        "set-cookie: wdctx=v5.abc123; Path=/; Secure\r\n"
        "content-type: text/html\r\n\r\n"
        "<html lang='pl'><div id='no-js-code'></div></html>"
    )
    assert ToolAdapter.classify_error(0, curl_429, "") == "RATE_LIMITED"
    assert ToolAdapter.classify_error(0, "HTTP/1.1 429 Too Many Requests\r\n", "") == "RATE_LIMITED"
    assert ToolAdapter.classify_error(0, "HTTP/2 403\r\nx-datadome: protected\r\n", "") == "RATE_LIMITED"
    assert ToolAdapter.classify_error(0, "HTTP/2 200 OK\r\n\r\n<html>ok</html>", "") == ""


def test_httpx_adapter_parses_jsonl_tech_waf_and_profile_detects_datadome(tmp_path: Path) -> None:
    line = json.dumps(
        {
            "url": "https://allegro.pl.allegrosandbox.pl",
            "port": "443",
            "scheme": "https",
            "host_ip": "5.134.211.92",
            "a": ["5.134.211.92"],
            "aaaa": ["2a02:dc8:30::121"],
            "tech": ["DataDome", "HSTS"],
            "status_code": 403,
        }
    )
    res = ReconWebAdapter().parse_output(
        target="https://allegro.pl.allegrosandbox.pl",
        args=["-tech-detect", "-json"],
        exit_code=0,
        duration_s=0.3,
        stdout=line + "\n",
        stderr="",
    )
    assert res.signals.get("waf") == "DataDome"
    assert "DataDome" in (res.signals.get("tech") or [])
    assert res.discovered_assets[0]["tech_stack"] == ["DataDome", "HSTS"]
    assert res.discovered_assets[0]["ip_v4"] == "5.134.211.92"
    assert res.discovered_assets[0]["ip_v6"] == "2a02:dc8:30::121"

    prof = TargetProfile("https://allegro.pl.allegrosandbox.pl", tmp_path / "target_profile.json")
    prof.technologies = ["DataDome", "HSTS"]
    prof.mark_profiled(steps_used=6)
    data = prof.to_dict()
    assert data["waf_detected"] is True
    assert data["waf_vendor"] == "DataDome"
    assert data["waf"] == "DataDome"


def test_nmap_adapter_never_puts_url_in_ipv6() -> None:
    stdout = (
        "Starting Nmap 7.991\n"
        "Nmap scan report for allegro.pl.allegrosandbox.pl (5.134.211.92)\n"
        "PORT    STATE SERVICE\n"
        "80/tcp  open  http\n"
        "443/tcp open  ssl/https\n"
    )
    res = NmapAdapter().parse_output(
        target="https://allegro.pl.allegrosandbox.pl",
        args=["-sV", "-Pn"],
        exit_code=0,
        duration_s=2.0,
        stdout=stdout,
        stderr="",
    )
    assert len(res.discovered_assets) == 1
    host_asset = res.discovered_assets[0]
    assert host_asset["ip_v4"] == "5.134.211.92"
    assert host_asset["ip_v6"] == ""


def test_browser_crawler_preserves_same_host_url_and_detects_datadome() -> None:
    adapter = BrowserCrawlerAdapter()
    cmd, _env = adapter.build_command(
        "https://allegro.pl.allegrosandbox.pl",
        ["--mode", "login", "--url", "https://allegro.pl.allegrosandbox.pl/login", "--max-pages", "3"],
    )
    assert "https://allegro.pl.allegrosandbox.pl/login" in cmd

    # Out-of-scope URL must still be rejected in favor of primary target
    cmd_oos, _ = adapter.build_command(
        "https://allegro.pl.allegrosandbox.pl",
        ["--url", "https://evil.example.com/login"],
    )
    assert "https://allegro.pl.allegrosandbox.pl" in cmd_oos
    assert "https://evil.example.com/login" not in cmd_oos

    dd_payload = json.dumps(
        {
            "ok": True,
            "visited_urls": ["https://allegro.pl.allegrosandbox.pl/"],
            "script_urls": ["https://js.datadome.co/tags.js"],
            "xhr_requests": [],
            "a11y_summaries": [],
            "stats": {"pages_visited": 1},
        }
    )
    parsed = adapter.parse_output(
        target="https://allegro.pl.allegrosandbox.pl",
        args=[],
        exit_code=0,
        duration_s=1.0,
        stdout=dd_payload,
        stderr="",
    )
    assert parsed.error_kind == "RATE_LIMITED"
    assert parsed.signals.get("waf_challenge") is True


def test_http_probe_filters_robots_wildcards_and_supports_stealth(monkeypatch: pytest.MonkeyPatch) -> None:
    seen_headers: list[dict[str, str]] = []

    class FakeResp:
        def __init__(self, status_code: int, text: str, url: str) -> None:
            self.status_code = status_code
            self.text = text
            self.content = text.encode("utf-8")
            self.url = url
            self.headers = {"content-type": "text/plain"}

    class FakeClient:
        def __init__(self, **kwargs: Any) -> None:
            pass

        def __enter__(self) -> "FakeClient":
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def get(self, url: str, headers: dict[str, str] | None = None) -> FakeResp:
            seen_headers.append(dict(headers or {}))
            if url.endswith("/robots.txt"):
                return FakeResp(
                    200,
                    "User-agent: *\nDisallow: /*.php*\nDisallow: /*gclid=*\nDisallow: /auth/oauth/authorize\nDisallow: /cart/ # comment\n",
                    url,
                )
            return FakeResp(200, "<html><title>Test</title></html>", url)

    monkeypatch.setattr(http_probe.httpx, "Client", FakeClient)
    out = http_probe.run_probe("https://allegro.pl.allegrosandbox.pl", mode="recon", stealth=True)
    eps = out["endpoints"]
    assert "https://allegro.pl.allegrosandbox.pl/auth/oauth/authorize" in eps
    assert "https://allegro.pl.allegrosandbox.pl/cart/" in eps
    assert not any("*" in e for e in eps)
    assert "Mozilla/5.0" in seen_headers[0].get("User-Agent", "")
    assert "--stealth" in HttpProbeAdapter().to_stealth_args(["--mode", "recon"])


@pytest.mark.asyncio
@pytest.mark.parametrize("auth_args", [
    ["--auth-header", "Authorization: JWT fake-jwt-secret"],
    ["--auth-header=X-Fixture: fake-jwt-secret"],
])
async def test_runner_skips_noop_stealth_retry_and_redacts_artifact(
    tmp_path: Path, auth_args: list[str]
) -> None:
    mission_dir = tmp_path / "m-test"
    store = MissionStore(mission_dir)
    store.create_mission(
        mission_id="m-test",
        prompt="test",
        target="https://example.test",
        command_type="pen-test-app",
        autonomy_mode="autonomous",
        max_hours=1.0,
        config={},
    )
    allow = Allowlist(
        mission_id="m-test",
        written_authorization_ref="test-ref",
        urls=["https://example.test"],
    )
    calls: list[list[str]] = []

    async def fake_exec(adapter: ToolAdapter, target: str, args: list[str], timeout_s: float):
        calls.append(list(args))
        return 0, "HTTP/2 429 \r\nset-cookie: wdctx=abc\r\n", "", False

    runner = ToolRunner(
        adapters=AdapterRegistry(),
        scope_guard=ScopeGuard(allow, AuditLogger(mission_dir / "audit.jsonl")),
        resource_guard=ResourceGuard(ResourceGuardConfig()),
        store=store,
        evidence_store=EvidenceStore(mission_dir / "artifacts"),
        config=RunnerConfig(max_retries=2),
        custom_executor=fake_exec,
    )
    action = PlannedAction(
        hypothesis_id=1,
        component="auth",
        tool="curl",
        target="https://example.test",
        args=["-s", "-i", "--password", "SuperSecret123!", *auth_args, "https://example.test/login"],
        risk_level=RiskLevel.LOW,
    )
    res, _h, _sp = await runner.execute("m-test", 1, action)
    assert res.error_kind == "RATE_LIMITED"
    # GenericCliAdapter.to_stealth_args is a no-op -> must NOT waste a second identical call
    assert len(calls) == 1
    art_text = Path(res.artifact_path).read_text(encoding="utf-8")
    assert "SuperSecret123!" not in art_text
    assert any("fake-jwt-secret" in arg for arg in calls[0])
    assert "fake-jwt-secret" not in art_text
    assert REDACTED in art_text
    assert "fake-jwt-secret" not in (mission_dir / "audit.jsonl").read_text()
    assert runner.scope_guard.audit.verify_chain()


def test_redaction_strips_passwords_from_args_tries_and_lessons(tmp_path: Path) -> None:
    raw_args = [
        "--mode", "bootstrap", "--username", "user@example.com", "--password", "sjkfhwiueyui*&F^Av9807",
        "--auth-header", "X-Fixture: fake-jwt-secret",
    ]
    safe = redact_cli_args(raw_args)
    assert "sjkfhwiueyui*&F^Av9807" not in " ".join(safe)
    assert REDACTED in safe

    assert "sjkfhwiueyui*&F^Av9807" not in redact_secrets_in_text(
        "Please verify credentials `user@example.com` / `sjkfhwiueyui*&F^Av9807`."
    )

    store = MissionStore(tmp_path / "m-red")
    store.create_mission(
        mission_id="m-red",
        prompt="test",
        target="https://example.test",
        command_type="pen-test-app",
        autonomy_mode="autonomous",
        max_hours=1.0,
        config={},
    )
    store.record_try(
        mission_id="m-red",
        step_num=1,
        hypothesis_id=None,
        component="auth",
        tool_name="auth_fuzz",
        command_hash="abc",
        args=raw_args,
        duration_s=0.5,
        exit_code=0,
        outcome_class="NO_SIGNAL",
        info_gain_score=0.0,
        ratchet_decision="DISCARD",
        lesson_learned="DISCARD: auth_fuzz failed with --password sjkfhwiueyui*&F^Av9807",
        artifact_path="",
        summary={},
    )
    jsonl = (tmp_path / "m-red" / "tries.jsonl").read_text(encoding="utf-8")
    assert "sjkfhwiueyui*&F^Av9807" not in jsonl
    assert "fake-jwt-secret" not in jsonl
    assert "fake-jwt-secret" not in store.list_tries("m-red")[0]["args_json"]
    assert "fake-jwt-secret" not in redact_secrets_in_text("--auth-header=JWT fake-jwt-secret")
    assert REDACTED in jsonl

    res = StructuredToolResult(
        tool_name="auth_fuzz",
        target="https://example.test",
        args=raw_args,
        exit_code=0,
        duration_s=0.5,
    )
    lesson = LearningRatchet.deterministic_lesson(OutcomeClass.NO_SIGNAL, res, "auth", [])
    assert "sjkfhwiueyui*&F^Av9807" not in lesson
    assert REDACTED in lesson


def test_bounty_context_formats_dict_qualifying_findings() -> None:
    ctx = build_bounty_context(
        bounty_meta={
            "bounty_id": "BP-0002",
            "program_name": "Allegro Bug Bounty",
            "qualifying_findings": [
                {
                    "severity_or_category": "Critical (CVSS 9.5-10.0)",
                    "reward_amount": "€2,500 - €5,000",
                    "examples": "RCE, Auth Bypass",
                }
            ],
        }
    )
    assert len(ctx.qualifying_findings) == 1
    assert not ctx.qualifying_findings[0].startswith("{")
    assert "Critical (CVSS 9.5-10.0)" in ctx.qualifying_findings[0]


@pytest.mark.asyncio
async def test_router_disables_thinking_for_utility_compactor_and_retries_truncated_json() -> None:
    router = LlamaSwapRouter(LLMConfig())
    calls: list[dict[str, Any]] = []

    async def fake_raw_chat(**kwargs: Any) -> dict[str, Any]:
        calls.append(kwargs)
        if kwargs.get("json_schema") is not None:
            if len(calls) == 2:
                # Retry keeps the schema and succeeds with valid JSON
                return {
                    "choices": [{"finish_reason": "stop", "message": {"content": '{"tool": "http_probe", "args": ["--stealth"]}'}}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                }
            # First structured call truncated mid-JSON (non-empty content + finish_reason=length)
            return {
                "choices": [{"finish_reason": "length", "message": {"content": '{"tool": "http_probe", "args": ["--mo'}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 50},
            }
        if len(calls) == 2:
            # Retry succeeds with valid JSON
            return {
                "choices": [{"finish_reason": "stop", "message": {"content": '{"tool": "http_probe", "args": ["--stealth"]}'}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
            }
        return {
            "choices": [{"finish_reason": "stop", "message": {"content": "Concrete short lesson."}}],
            "usage": {"prompt_tokens": 50, "completion_tokens": 10},
        }

    router._raw_chat = fake_raw_chat  # type: ignore[method-assign]

    resp = await router.chat(
        role="orchestrator",
        messages=[{"role": "user", "content": "plan"}],
        json_schema={"type": "object"},
        max_tokens=512,
    )
    assert resp.parsed_json == {"tool": "http_probe", "args": ["--stealth"]}
    assert len(calls) == 2
    assert calls[1]["max_tokens"] >= 2048

    calls.clear()
    await router.chat(role="utility_compactor", messages=[{"role": "user", "content": "distill"}], max_tokens=256)
    assert calls[0]["disable_thinking"] is True


def test_reflector_uses_post_reflection_tries_and_deduplicates_manual_hypotheses(tmp_path: Path) -> None:
    store = MissionStore(tmp_path / "m-ref")
    store.create_mission(
        mission_id="m-ref",
        prompt="test",
        target="https://example.test",
        command_type="pen-test-app",
        autonomy_mode="autonomous",
        max_hours=1.0,
        config={},
    )
    for step in range(1, 5):
        store.record_try(
            mission_id="m-ref",
            step_num=step,
            hypothesis_id=None,
            component="c",
            tool_name="curl",
            command_hash=f"h{step}",
            args=[],
            duration_s=0.1,
            exit_code=0,
            outcome_class="NO_SIGNAL",
            info_gain_score=0.0,
            ratchet_decision="DISCARD",
            lesson_learned="discard",
            artifact_path="",
            summary={},
        )
    ref = MissionReflector(store)
    ref._last_reflection_step = 4
    # Only 3 new steps (5, 6, 7) since last reflection -> must NOT trigger "4 consecutive DISCARD tries"
    for step in (5, 6, 7):
        store.record_try(
            mission_id="m-ref",
            step_num=step,
            hypothesis_id=None,
            component="c",
            tool_name="curl",
            command_hash=f"h{step}",
            args=[],
            duration_s=0.1,
            exit_code=0,
            outcome_class="NO_SIGNAL",
            info_gain_score=0.0,
            ratchet_decision="DISCARD",
            lesson_learned="discard",
            artifact_path="",
            summary={},
        )
    should, reason = ref.should_reflect(mission_id="m-ref", step_num=7, interval_tries=6)
    assert should is False, f"Unexpected trigger: {reason}"

    # Apply reflection: filter manual-only hypotheses & near-duplicates, redact operator_question
    store.add_hypothesis(
        "m-ref",
        title="Unauthenticated API Endpoint Enumeration (GraphQL/REST)",
        component="reflector-api_surface",
        layer="api_surface",
        priority=95.0,
    )
    report = ref._apply_reflection(
        mission_id="m-ref",
        step_num=7,
        trigger_reason="test",
        used_llm=True,
        plan={
            "is_productive": False,
            "assessment": "Blocked by DataDome",
            "issues_detected": [],
            "new_hypotheses": [
                {"title": "Manual Session Import via Operator", "layer": "auth_fuzz", "priority": 100},
                {"title": "Unauthenticated API Surface Enumeration (GraphQL/REST)", "layer": "api_surface", "priority": 90},
                {"title": "Passive JS Bundle Endpoint Extraction", "layer": "web_spa", "priority": 92},
            ],
            "operator_question": "Verify user@example.com / SecretPass99!",
        },
    )
    assert len(report.hypotheses_added) == 1
    assert "SecretPass99!" not in report.operator_question
    assert REDACTED in report.operator_question


def test_auth_fuzz_env_credentials_login_failed_classified_as_auth_required() -> None:
    from harness.adapters.auth import AuthFuzzAdapter

    payload = json.dumps(
        {
            "endpoints": [],
            "params": [],
            "assets": [],
            "candidate_findings": [],
            "signals": {
                "mode": "bootstrap",
                "requests": 0,
                "auth_mode": "unavailable",
                "reason": "env_credentials_login_failed",
            },
        }
    )
    res = AuthFuzzAdapter().parse_output(
        target="https://allegro.pl.allegrosandbox.pl",
        args=["--mode", "bootstrap"],
        exit_code=0,
        duration_s=1.0,
        stdout=payload,
        stderr="",
    )
    assert res.error_kind == "AUTH_REQUIRED"


@pytest.mark.asyncio
async def test_runner_dedups_canonical_sanitized_commands_across_invented_flags(tmp_path: Path) -> None:
    mission_dir = tmp_path / "m-dedup"
    store = MissionStore(mission_dir)
    store.create_mission(
        mission_id="m-dedup",
        prompt="test",
        target="https://example.test",
        command_type="pen-test-app",
        autonomy_mode="autonomous",
        max_hours=1.0,
        config={},
    )
    allow = Allowlist(
        mission_id="m-dedup",
        written_authorization_ref="test-ref",
        urls=["https://example.test"],
    )

    async def fake_exec(adapter: ToolAdapter, target: str, args: list[str], timeout_s: float):
        return 0, json.dumps({"endpoints": [], "signals": {"mode": "bootstrap", "auth_mode": "unavailable", "reason": "env_credentials_login_failed"}}), "", False

    runner = ToolRunner(
        adapters=AdapterRegistry(),
        scope_guard=ScopeGuard(allow, AuditLogger(mission_dir / "audit.jsonl")),
        resource_guard=ResourceGuard(ResourceGuardConfig()),
        store=store,
        evidence_store=EvidenceStore(mission_dir / "artifacts"),
        config=RunnerConfig(max_retries=1),
        custom_executor=fake_exec,
    )
    a1 = PlannedAction(
        hypothesis_id=1,
        component="auth",
        tool="auth_fuzz",
        target="https://example.test",
        args=["--mode", "bootstrap", "--rate", "0.01"],
        risk_level=RiskLevel.LOW,
    )
    res1, hash1, sp1 = await runner.execute("m-dedup", 1, a1)
    assert sp1 is None
    store.record_try(
        mission_id="m-dedup",
        step_num=1,
        hypothesis_id=None,
        component="auth",
        tool_name="auth_fuzz",
        command_hash=hash1,
        args=a1.args,
        duration_s=0.1,
        exit_code=0,
        outcome_class="AUTH_REQUIRED",
        info_gain_score=0.0,
        ratchet_decision="DISCARD",
        lesson_learned="auth required",
        artifact_path="",
        summary={},
    )

    # Different LLM-invented flag (--rate 0.05) sanitizes to identical command -> must be DUPLICATE_TRY
    a2 = PlannedAction(
        hypothesis_id=2,
        component="auth",
        tool="auth_fuzz",
        target="https://example.test",
        args=["--mode", "bootstrap", "--rate", "0.05"],
        risk_level=RiskLevel.LOW,
    )
    _res2, _hash2, sp2 = await runner.execute("m-dedup", 2, a2)
    assert sp2 == "DUPLICATE_TRY"


def test_reflector_skips_dead_vector_layers_and_backs_off(tmp_path: Path) -> None:
    store = MissionStore(tmp_path / "m-dead")
    store.create_mission(
        mission_id="m-dead",
        prompt="test",
        target="https://example.test",
        command_type="pen-test-app",
        autonomy_mode="autonomous",
        max_hours=1.0,
        config={},
    )
    store.add_constraint(
        "m-dead",
        scope_key="*",
        constraint_type="DEAD_VECTOR",
        pattern="web_spa",
        remediation="pivoted",
    )
    ref = MissionReflector(store)
    report = ref._apply_reflection(
        mission_id="m-dead",
        step_num=10,
        trigger_reason="test",
        used_llm=True,
        plan={
            "is_productive": False,
            "assessment": "Stalled",
            "issues_detected": ["WAF"],
            "new_hypotheses": [
                {"title": "Another SPA crawl attempt", "layer": "web_spa", "priority": 100},
                {"title": "Check TLS cipher posture", "layer": "tls", "priority": 80},
            ],
        },
    )
    assert len(report.hypotheses_added) == 1
    assert ref._consecutive_unproductive == 1
    # With backoff=2, periodic interval scales from 6 to 12 steps
    ref._last_reflection_step = 10
    for s in range(11, 17):
        store.record_try(
            mission_id="m-dead",
            step_num=s,
            hypothesis_id=None,
            component="c",
            tool_name="curl",
            command_hash=f"h{s}",
            args=[],
            duration_s=0.1,
            exit_code=0,
            outcome_class="NO_SIGNAL",
            info_gain_score=0.0,
            ratchet_decision="DISCARD",
            lesson_learned="discard",
            artifact_path="",
            summary={},
        )
    # 5 steps after step 10 (< min_anomaly_gap=6 and < effective_interval=12) -> must NOT fire yet
    should, _ = ref.should_reflect(mission_id="m-dead", step_num=15, interval_tries=6)
    assert should is False


def test_strix_adapter_surfaces_failed_run_error_and_planner_wires_subharnesses() -> None:
    from harness.adapters.strix import StrixCtlAdapter
    from harness.core.planner import TECHNIQUE_TIERS

    payload = json.dumps(
        {
            "endpoints": [],
            "params": [],
            "assets": [],
            "candidate_findings": [],
            "signals": {
                "strix_status": "failed",
                "run_id": "20261214-203719-3295608",
                "elapsed_s": 65,
                "exit_code": 1,
                "strix_error": "LLM CONNECTION FAILED: Error code: 500 - upstream command exited prematurely",
            },
        }
    )
    res = StrixCtlAdapter().parse_output(
        target="https://allegro.pl.allegrosandbox.pl",
        args=["collect"],
        exit_code=0,
        duration_s=0.1,
        stdout=payload,
        stderr="",
    )
    assert res.error_kind == "TOOL_CRASH"
    assert "LLM CONNECTION FAILED" in res.summary_text

    assert "web_spa" in TECHNIQUE_TIERS
    spa_tools = {t for t, *_ in TECHNIQUE_TIERS["web_spa"]}
    assert "js_reverse" in spa_tools
    api_tools = {t for t, *_ in TECHNIQUE_TIERS["api_surface"]}
    assert "hexstrike_ai" in api_tools and "schemathesis" in api_tools
    deep_tools = {t for t, *_ in TECHNIQUE_TIERS["deep_exploit"]}
    assert {"strixctl", "hexstrike_ai", "shannonctl"}.issubset(deep_tools)
