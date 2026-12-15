"""Regression tests for the 2026-12-14 Decathlon live-run issues (m-db62c9bb).

Covered fixes:
1. Missing tool binary -> TOOL_UNAVAILABLE registration + fast skip (no TOOL_CRASH per step).
2. WAF/rate-limit responses no longer throttle the whole harness: stealth pacing is per-target,
   auth/login tools are cooldown-exempt, and repeated WAF blocks short-circuit a tool+target pair.
3. LLM decision ledger carries mission_id (was empty for every LLM_DECISION event).
4. Truncated structured output (finish_reason=length, mid-JSON content) now retries once.
5. Payload/data flag values in tool args are test DATA, not probe targets (scope-guard FP fix).
6. Built-in probe honors REDLOOM_USER_AGENT (program-mandated UA).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from harness.core.event_log import EventLogger
from harness.llm.router import LlamaSwapRouter, set_mission_context
from harness.config import HarnessConfig, LLMConfig
from harness.models import Allowlist, PlannedAction


def _read(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _router(tmp_path: Path, handler) -> tuple[LlamaSwapRouter, EventLogger]:
    ev = EventLogger(tmp_path / "events.jsonl", min_level="INFO")
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler), base_url="http://127.0.0.1:8080/v1"
    )
    return LlamaSwapRouter(LLMConfig(), http_client=client, event_logger=ev), ev


# --- 3. LLM decision ledger carries mission_id ----------------------------------------


def test_llm_decision_carries_mission_id(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": '{"next_tool":"nmap"}'}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            },
        )

    router, _ev = _router(tmp_path, handler)
    set_mission_context("m-mission42")
    try:
        asyncio.run(
            router.chat(
                role="orchestrator",
                messages=[{"role": "user", "content": "choose tool"}],
                json_schema={"title": "plan", "type": "object", "properties": {}},
            )
        )
    finally:
        set_mission_context("")
    rows = [r for r in _read(tmp_path / "events.jsonl") if r["event_code"] == "LLM_DECISION"]
    assert rows, "expected an LLM_DECISION record"
    assert all(r["mission_id"] == "m-mission42" for r in rows)


# --- 4. Truncated JSON (finish_reason=length) retries with a larger budget --------------


def test_truncated_json_retries_with_larger_budget(tmp_path: Path) -> None:
    calls: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        calls.append(body)
        if len(calls) == 1:
            # reasoning consumed the budget; content cut off mid-JSON
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": '{"hypotheses": [{"title": "trunc',
                                "reasoning_content": "let me think about vectors...",
                            },
                            "finish_reason": "length",
                        }
                    ],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 50},
                },
            )
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {"content": '{"hypotheses": [{"title": "IDOR on /api/cart"}]}'},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 110, "completion_tokens": 20},
            },
        )

    router, _ev = _router(tmp_path, handler)
    resp = asyncio.run(
        router.chat(
            role="orchestrator",
            messages=[{"role": "user", "content": "chain findings"}],
            json_schema={"title": "hyps", "type": "object", "properties": {}},
        )
    )
    assert len(calls) == 2, "expected one larger-budget retry after truncation"
    assert calls[1]["max_tokens"] > calls[0]["max_tokens"]
    assert resp.parsed_json == {"hypotheses": [{"title": "IDOR on /api/cart"}]}
    codes = {r["event_code"] for r in _read(tmp_path / "events.jsonl")}
    assert "LLM_TRUNCATED_RETRY" in codes


# --- Runner fixture (missing binary / WAF cooldown / per-target stealth) ----------------


def _runner(tmp_path: Path, executor):
    from harness.adapters.registry import AdapterRegistry
    from harness.core.memory import MissionStore
    from harness.core.resource_guard import ResourceGuard
    from harness.core.runner import ToolRunner
    from harness.core.verifiers import EvidenceStore
    from harness.policy.audit import AuditLogger
    from harness.policy.scope_guard import ScopeGuard

    cfg = HarnessConfig()
    store = MissionStore(tmp_path / "mission.db")
    store.create_mission(
        mission_id="m-fix", target="https://www.decathlon.pl",
        command_type="bounty", autonomy_mode="autonomous", prompt="t",
    )
    allowlist = Allowlist(
        mission_id="m-fix", owner_type="external_bug_bounty", offensive_mode="aggressive",
        written_authorization_ref="BP-0003", urls=["https://www.decathlon.pl"],
    )
    ev = EventLogger(tmp_path / "events.jsonl", min_level="INFO")
    runner = ToolRunner(
        config=cfg.runner,
        store=store,
        scope_guard=ScopeGuard(allowlist, AuditLogger(tmp_path / "audit.jsonl")),
        adapters=AdapterRegistry(auto_discover=False),
        evidence_store=EvidenceStore(tmp_path / "evidence"),
        resource_guard=ResourceGuard(cfg.resource_guard, memory_reader=lambda: (128.0, 64.0, 50.0)),
        custom_executor=executor,
        event_logger=ev,
    )
    return runner, ev


# --- 1. Missing binary registers TOOL_UNAVAILABLE and is skipped -----------------------


def test_missing_binary_registers_unavailable_and_skips(tmp_path: Path) -> None:
    calls: list[str] = []

    async def executor(adapter, target, args, timeout_s):
        calls.append(adapter.name)
        return (127, "", "Binary not found: kali-run (FileNotFoundError)", False)

    runner, ev = _runner(tmp_path, executor)
    action = PlannedAction(hypothesis_id=1, component="recon", tool="nmap", target="https://www.decathlon.pl", args=["-p80"])
    res1, _h, s1 = asyncio.run(runner.execute("m-fix", 1, action))
    assert res1.error_kind == "TOOL_UNAVAILABLE"
    assert s1 == "TOOL_UNAVAILABLE"
    assert len(calls) == 1

    # Second use of the same tool must NOT spawn anything again.
    res2, _h2, s2 = asyncio.run(runner.execute("m-fix", 2, action))
    assert res2.error_kind == "TOOL_UNAVAILABLE"
    assert len(calls) == 1, "unavailable tool must be skipped without re-spawning"

    codes = {r["event_code"] for r in _read(tmp_path / "events.jsonl")}
    assert "TOOL_UNAVAILABLE" in codes and "TOOL_CRASH" not in codes


# --- 2. WAF cooldown short-circuits repeated blocks; login tools exempt ----------------


def test_waf_cooldown_short_circuits_repeated_blocks(tmp_path: Path) -> None:
    calls: list[tuple[str, list[str]]] = []

    async def executor(adapter, target, args, timeout_s):
        calls.append((adapter.name, list(args)))
        return (0, "status_code: 429 too many requests", "", False)

    runner, ev = _runner(tmp_path, executor)
    results = []
    for step in range(1, 5):
        action = PlannedAction(
            hypothesis_id=1, component="recon", tool="httpx",
            target="https://www.decathlon.pl", args=["-u", f"-tag{step}"],
        )
        res, _h, sp = asyncio.run(runner.execute("m-fix", step, action))
        results.append((res, sp))
    # After WAF_COOLDOWN_AFTER_HITS consecutive verdicts the tool+target pair stops spawning.
    assert results[-1][0].error_kind == "RATE_LIMITED"
    assert results[-1][1] == "WAF_COOLDOWN"
    assert "cooldown" in results[-1][0].summary_text.lower()
    n_calls = len(calls)
    action = PlannedAction(hypothesis_id=1, component="recon", tool="httpx", target="https://www.decathlon.pl", args=["-u", "-tag9"])
    asyncio.run(runner.execute("m-fix", 9, action))
    assert len(calls) == n_calls, "cooled-down tool must not spawn while in cooldown"

    codes = {r["event_code"] for r in _read(tmp_path / "events.jsonl")}
    assert "TOOL_WAF_COOLDOWN" in codes and "TOOL_WAF_COOLDOWN_SKIP" in codes


def test_auth_tools_never_cooldown_blocked(tmp_path: Path) -> None:
    """Harness must not get blocked when logging into different apps: auth/replay tools
    keep executing even while the same target is in WAF cooldown for recon tools."""
    calls: list[str] = []

    async def executor(adapter, target, args, timeout_s):
        calls.append(adapter.name)
        if adapter.name == "httpx":
            return (0, "status_code: 429 too many requests", "", False)
        return (0, "session cookie refreshed ok", "", False)

    runner, _ev = _runner(tmp_path, executor)
    for step in range(1, 6):
        action = PlannedAction(
            hypothesis_id=1, component="recon", tool="httpx",
            target="https://www.decathlon.pl", args=["-u", f"-t{step}"],
        )
        asyncio.run(runner.execute("m-fix", step, action))
    # Cooldown active for httpx; auth_fuzz must still run.
    before = len(calls)
    auth_action = PlannedAction(
        hypothesis_id=2, component="auth", tool="auth_fuzz",
        target="https://www.decathlon.pl", args=["mode=login"],
    )
    res, _h, _s = asyncio.run(runner.execute("m-fix", 7, auth_action))
    assert len(calls) > before, "auth/login tool must not be gated by WAF cooldown"
    assert res.error_kind != "RATE_LIMITED"


# --- 2b. Stealth pacing is per-target, not global --------------------------------------


def test_stealth_rate_is_per_target(tmp_path: Path) -> None:
    from harness.policy.audit import AuditLogger
    from harness.policy.scope_guard import ScopeGuard

    allowlist = Allowlist(
        mission_id="m-fix", owner_type="external_bug_bounty", offensive_mode="aggressive",
        written_authorization_ref="BP-0003", urls=["https://www.decathlon.pl", "https://other-app.example"],
    )
    guard = ScopeGuard(allowlist, AuditLogger(tmp_path / "audit.jsonl"))
    limiter = guard.rate_limiter
    default_rate = limiter.rate
    guard.apply_stealth_rate("https://www.decathlon.pl", 0.5)
    assert limiter._key_rates["www.decathlon.pl"] == 0.5
    assert limiter.rate == default_rate, "global default rate must stay untouched"
    # Other apps keep the default pacing (no multi-second block).
    assert limiter.acquire("other-app.example", block=False) is True
    guard.clear_stealth_rate("https://www.decathlon.pl")
    assert "www.decathlon.pl" not in limiter._key_rates


# --- 5. Payload flag values are DATA, not scope targets --------------------------------


def test_scope_guard_payload_url_not_a_violation(tmp_path: Path) -> None:
    from harness.policy.audit import AuditLogger
    from harness.policy.scope_guard import ScopeGuard, ScopeViolationError

    allowlist = Allowlist(
        mission_id="m-fix", owner_type="external_bug_bounty", offensive_mode="aggressive",
        written_authorization_ref="BP-0003", urls=["https://www.decathlon.pl"],
    )
    guard = ScopeGuard(allowlist, AuditLogger(tmp_path / "audit.jsonl"))
    # Real run: `http_probe --param redirect --payload https://example.com` was falsely blocked.
    guard.authorize(
        tool="http_probe",
        target="https://www.decathlon.pl",
        args=["--param", "redirect", "--payload", "https://example.com"],
        apply_rate_limit=False,
    )
    # A bare extra URL arg is still a real scope target and must be blocked.
    with pytest.raises(ScopeViolationError):
        guard.authorize(
            tool="http_probe",
            target="https://www.decathlon.pl",
            args=["https://evil.example"],
            apply_rate_limit=False,
        )


# --- M1 (review): Allegro block page text detected by browser crawler ------------------


def test_browser_crawler_detects_allegro_block_page_from_page_text(tmp_path: Path) -> None:
    from harness.adapters.browser import BrowserCrawlerAdapter

    payload = {
        "ok": True,
        "visited_urls": ["https://allegro.pl.allegrosandbox.pl"],
        "script_urls": [],
        "xhr_requests": [],
        "a11y_summaries": [
            {
                "url": "https://allegro.pl.allegrosandbox.pl",
                "roles": {"heading": 1},
                "page_title": "You have been blocked.",
                "body_excerpt": "You have been blocked. Why this blocking? Something about the behaviour of the browser has caught our attention.",
            }
        ],
        "stats": {"pages_visited": 1},
    }
    res = BrowserCrawlerAdapter().parse_output(
        target="https://allegro.pl.allegrosandbox.pl",
        args=["--max-pages", "1"],
        exit_code=0,
        duration_s=2.0,
        stdout=json.dumps(payload),
        stderr="",
    )
    assert res.error_kind == "RATE_LIMITED"
    assert res.signals.get("waf_challenge_detected") is True
    assert "anti-bot" in res.summary_text.lower() or "waf" in res.summary_text.lower()


# --- 6. Program-mandated User-Agent via env --------------------------------------------


def test_http_probe_uses_program_user_agent(tmp_path: Path, monkeypatch) -> None:
    import os

    from harness.tools import http_probe

    seen: dict[str, str] = {}

    class FakeResp:
        status_code = 200
        text = "<html><title>ok</title></html>"
        headers: dict[str, str] = {}
        url = "https://www.decathlon.pl"

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, headers=None, **k):
            seen.update(headers or {})
            return FakeResp()

    monkeypatch.setenv("REDLOOM_USER_AGENT", "decathlon-bug-bounty")
    monkeypatch.setattr(http_probe.httpx, "Client", FakeClient)
    http_probe.run_probe("https://www.decathlon.pl")
    assert seen["User-Agent"] == "decathlon-bug-bounty"

    monkeypatch.delenv("REDLOOM_USER_AGENT")
    seen.clear()
    http_probe.run_probe("https://www.decathlon.pl")
    assert seen["User-Agent"] == "redloom-probe/0.1"


# --- Compliance headers propagate to builtin tool subprocesses ---------------------------


def test_compliance_env_exports_required_headers(tmp_path: Path) -> None:
    """BP-0002 requires the researcher contact email in the User-Agent of EVERY request. The runner
    must export the required-header set (and a derived UA) to builtin tool subprocesses so raw-socket
    tools like race_engine emit compliant bursts, not a bare default UA."""
    async def executor(adapter, target, args, timeout_s):
        return (0, '{"endpoints":[],"params":[],"assets":[],"candidate_findings":[],"signals":{}}', "", False)

    runner, _ = _runner(tmp_path, executor)
    runner.config.http_required_headers = {
        "User-Agent": "redloom-researcher/1.0 (+michal.konik.job@gmail.com)", "X-Program": "BP-0002",
    }
    env = runner._compliance_env()
    assert env["REDLOOM_USER_AGENT"] == "redloom-researcher/1.0 (+michal.konik.job@gmail.com)"
    assert json.loads(env["REDLOOM_HTTP_REQUIRED_HEADERS"]) == runner.config.http_required_headers


def test_compliance_env_empty_when_unset(tmp_path: Path) -> None:
    async def executor(adapter, target, args, timeout_s):
        return (0, "{}", "", False)

    runner, _ = _runner(tmp_path, executor)
    runner.config.http_required_headers = {}
    assert runner._compliance_env() == {}


# ---- Iteration 4 (BP-0003 DECATHLON prep): per-mission compliance override ----

def _mk_orch(tmp_path: Path, *, bounty_id: str = "", headers: dict[str, str] | None = None,
             program_key: str | None = None):
    from harness.config import HarnessConfig
    from harness.core.orchestrator import MissionOrchestrator
    from harness.models import Allowlist
    cfg = HarnessConfig()
    cfg.runner.http_program_key = "default"
    cfg.runner.http_required_headers = {}
    allow = Allowlist(mission_id="m-ovr", urls=["https://www.decathlon.pl/"], max_rps=5.0)
    return MissionOrchestrator(
        mission_id="m-ovr",
        prompt="/pen-test-web https://www.decathlon.pl/",
        target="https://www.decathlon.pl/",
        allowlist=allow,
        config=cfg,
        mission_dir=tmp_path / "m-ovr",
        bounty_id=bounty_id,
        http_required_headers=headers,
        http_program_key=program_key,
    )


def test_per_mission_compliance_header_override(tmp_path: Path) -> None:
    """A BP-0003 mission must emit the program's mandated User-Agent on EVERY request and
    namespace its egress by program, WITHOUT editing the global config or restarting."""
    orch = _mk_orch(tmp_path, bounty_id="BP-0003",
                    headers={"User-Agent": "decathlon-bug-bounty"})
    env = orch.runner._compliance_env()
    assert env.get("REDLOOM_USER_AGENT") == "decathlon-bug-bounty"
    assert json.loads(env["REDLOOM_HTTP_REQUIRED_HEADERS"]) == {"User-Agent": "decathlon-bug-bounty"}
    # egress program-key auto-derived from bounty_id
    assert orch.runner.config.http_program_key == "BP-0003"
    # the shared egress policy also carries the required header (defence in depth)
    assert orch.runner.http_service().policy.required_headers == {"User-Agent": "decathlon-bug-bounty"}


def test_per_mission_program_key_explicit_and_no_op(tmp_path: Path) -> None:
    # explicit program_key wins over bounty_id default
    orch = _mk_orch(tmp_path, bounty_id="BP-0004", program_key="BP-CUSTOM",
                    headers={"User-Agent": "x"})
    assert orch.runner.config.http_program_key == "BP-CUSTOM"
    # standalone run (no bounty, no headers): global runner config preserved unchanged
    orch2 = _mk_orch(tmp_path)
    assert orch2.runner.config.http_program_key == "default"
    assert orch2.runner._compliance_env() == {}


# --- 7. Orchestrator must prioritize the reward-qualifying layers (DECATHLON m-64654154) ---------
# Root cause: reward-grid metadata stores the paid-for bug classes under ``qualifying_vulns``, but
# build_bounty_context only read ``examples``/``description`` -> SQLi/XSS/IDOR/... never reached the
# reward-alignment matcher -> the money layers got no priority lift and infra (network@coverage-seed
# 95) starved them inside the bounded budget. Three coupled fixes, all asserted here.

def _bp0003_like_meta() -> dict:
    return {
        "bounty_id": "bp-test",
        "qualifying_findings": [
            {"severity_or_category": "Critical", "reward_amount": "2500 EUR",
             "qualifying_vulns": "Remote code execution (RCE), Code injections (SQLi, XXE), "
                                 "Cross-Site Scripting (XSS), CSRF, Open redirect, Authentication "
                                 "bypass, Business logic vulnerability, IDOR"},
            {"severity_or_category": "Low", "reward_amount": "50 EUR",
             "qualifying_vulns": "Open redirect, information disclosure"},
        ],
        "reward_table": [],
    }


def test_reward_grid_qualifying_vulns_reach_alignment_blob() -> None:
    """Fix #1: bug classes living under qualifying_vulns must survive into the alignment blob."""
    from harness.core.bounty_planner import build_bounty_context
    ctx = build_bounty_context(bounty_meta=_bp0003_like_meta())
    blob = " ".join(list(ctx.qualifying_findings or []) + [str(r) for r in (ctx.reward_table or [])]).lower()
    for kw in ("sqli", "xss", "rce", "idor", "csrf", "open redirect", "business logic", "authentication"):
        assert kw in blob, f"reward category {kw!r} dropped before the matcher"


def test_reward_aligned_layers_outrank_infrastructure_on_url_targets() -> None:
    """Fixes #2 + #3: aligned money layers carry a lift and beat pure infra on a web target."""
    from harness.core.bounty_planner import AssessmentPlan, BountyPlanRefiner, build_bounty_context
    ctx = build_bounty_context(bounty_meta=_bp0003_like_meta())
    layers = BountyPlanRefiner(router=None)._build_draft_layers(
        target_kind="url", initial_profile={}, bounty_ctx=ctx, existing_profile=None,
        available_tools=set(), excluded_layers=set())
    plan = AssessmentPlan(target="https://x.test/", target_kind="url", bounty_id="BP-TEST",
                          prioritized_layers=layers)
    ov = plan.layer_priority_overrides
    # reward categories pulled the money layers INTO the plan and marked them aligned
    aligned = {e["layer"] for e in layers if e.get("qualifying_alignment")}
    assert {"auth_fuzz", "web_sqli", "web_xss"} <= aligned, sorted(aligned)
    # aligned layers must carry a lift -> they strictly outrank demoted infra on a url target
    for money in ("auth_fuzz", "web_sqli", "web_xss", "web_cve"):
        assert money in ov, f"{money} missing from priority overrides"
        assert ov[money] > ov["network"], f"{money}={ov[money]} still below network={ov['network']}"
    # pure infra is pushed to the back for url targets; non-url targets are untouched
    assert ov["network"] == 60.0
    plan_ip = AssessmentPlan(target="10.0.0.0/24", target_kind="network", bounty_id="BP-TEST",
                             prioritized_layers=layers)
    assert "network" not in plan_ip.layer_priority_overrides


# --------------------------------------------------------------------------- 8
# Decision -> execution fidelity: the built-in adapter arg filter silently drops
# non-whitelisted flags (surface.py). On BP-0004 (m-643198a4) the LLM decided the
# reward-qualifying escalation (--escalation-field tier --escalation-value pro) plus the
# operator session (--auth-header) and the object id for BOLA (--user-id); the filter
# stripped all four, the tool still exited 0, and every try was recorded as if decided
# intent had executed. The flags are now whitelisted — and must keep the token verbatim.

def test_auth_fuzz_adapter_preserves_reward_escalation_flags() -> None:
    from harness.adapters.auth import AuthFuzzAdapter

    adapter = AuthFuzzAdapter()
    raw = ["--mode", "mass_assign",
           "--escalation-field", "tier",
           "--escalation-value", "pro",
           "--auth-header", "Authorization: Bearer eyJhbGciOi.SIGNATURE.tok",
           "--user-id", "A6Y0GPBcl3eYuFgOT1PwgDGhhx53",
           "--endpoints", "/api/me,/api/subscription",
           "--rate-limit-ms", "3000", "--stealth"]
    clean = adapter._sanitize_builtin_args("https://app.intothecryptoverse.com", raw)
    joined = " ".join(clean)
    assert "--escalation-field tier" in joined
    assert "--escalation-value pro" in joined
    assert "--user-id A6Y0GPBcl3eYuFgOT1PwgDGhhx53" in joined
    assert "--endpoints /api/me,/api/subscription" in joined
    assert "--stealth" in clean
    # Case-sensitive credential material must NOT be lowercased (JWTs/IDs are case-sensitive).
    assert "Authorization: Bearer eyJhbGciOi.SIGNATURE.tok" in clean
    # Unknown-to-the-tool flags stay dropped, else the tool's strict argparse exits 2.
    assert "--rate-limit-ms" not in clean and "3000" not in clean


def test_auth_fuzz_adapter_drops_url_flags_keeps_decided_mode() -> None:
    from harness.adapters.auth import AuthFuzzAdapter

    adapter = AuthFuzzAdapter()
    clean = adapter._sanitize_builtin_args("https://app.intothecryptoverse.com",
                                          ["--url", "https://evil.test", "--mode", "priv_esc"])
    assert "--url" not in clean and "https://evil.test" not in clean
    assert clean[:2] == ["--mode", "logic_abuse"]  # alias mapped, target injected by build_command
    cmd, env = adapter.build_command("https://app.intothecryptoverse.com", ["--mode", "priv_esc"])
    assert cmd[-1] == "https://app.intothecryptoverse.com"  # harness owns the target
    assert cmd[:3] == [cmd[0], "-m", "harness.tools.tier2_auth"]
    assert isinstance(env, dict)


# --- 9. Decision→execution fidelity: silent flag drops are observable + declared ---------
# (m-643198a4, BP-0004: the reward probe --escalation-field tier was dropped by the adapter
#  whitelist, so a decided step silently executed as a weaker command and still exited 0.)


def test_dropped_decision_args_emit_one_ledger_event(tmp_path: Path) -> None:
    async def executor(adapter, target, args, timeout_s):
        return (0, json.dumps({"endpoints": [], "candidate_findings": [], "signals": {"mode": "bola"}}), "", False)

    runner, ev = _runner(tmp_path, executor)
    action = PlannedAction(
        hypothesis_id=1, component="auth_fuzz", tool="auth_fuzz",
        target="https://www.decathlon.pl",
        args=["--mode", "bola", "--rate-limit-ms", "3000"],
    )
    _res, _h, _st = asyncio.run(runner.execute("m-fix", 1, action))
    _res, _h, _st = asyncio.run(runner.execute("m-fix", 2, action))  # repeated decision
    hits = [r for r in _read(tmp_path / "events.jsonl") if r["event_code"] == "DECISION_ARGS_DROPPED"]
    assert len(hits) == 1, "dropped flags are reported once per tool+flag, not per step"
    assert "--rate-limit-ms" in json.dumps(hits[0]["details"])
    assert hits[0]["mission_id"] == "m-fix"


def test_supported_decision_args_emit_no_drop_event(tmp_path: Path) -> None:
    async def executor(adapter, target, args, timeout_s):
        return (0, json.dumps({"endpoints": [], "candidate_findings": [], "signals": {"mode": "mass_assign"}}), "", False)

    runner, _ev = _runner(tmp_path, executor)
    action = PlannedAction(
        hypothesis_id=1, component="auth_fuzz", tool="auth_fuzz",
        target="https://www.decathlon.pl",
        args=["--mode", "mass_assign", "--allow-write", "--escalation-field", "tier", "--escalation-value", "pro"],
    )
    asyncio.run(runner.execute("m-fix", 1, action))
    codes = [r["event_code"] for r in _read(tmp_path / "events.jsonl")]
    assert "DECISION_ARGS_DROPPED" not in codes  # the decided intent survives to the CLI


def test_prompt_catalog_declares_accepted_flags() -> None:
    """The planner must see each probe's real CLI surface, or it keeps inventing flags."""
    from harness.adapters.registry import AdapterRegistry
    from harness.core.markdown_brain import format_tool_catalog_for_prompt

    cat = format_tool_catalog_for_prompt(AdapterRegistry(auto_discover=False), check_availability=False)
    auth_line_idx = [i for i, l in enumerate(cat.splitlines()) if l.startswith("- `auth_fuzz`")]
    assert auth_line_idx, "auth_fuzz missing from the LLM tool catalog"
    contract = cat.splitlines()[auth_line_idx[0] + 1]
    assert "--escalation-field" in contract and "--escalation-value" in contract
    assert "bola|mass_assign|logic_abuse" in contract.replace("bootstrap|", "bootstrap|")
    assert "unlisted flags are dropped" in contract


# --- 10. Replay-wired probes always receive the mission context --------------------------
# (m-643198a4, BP-0004: the runner set REDLOOM_HTTP_REPLAY_ENABLED=1 for autorize_engine but
#  only ever passed --mission-dir/--mission-id to race_engine, so 4/4 autorize tries exited 2
#  with INTEGRATION_UNAVAILABLE — the BOLA/BFLA/mass-assignment matrix could never run.)


@pytest.mark.parametrize("replay", [False, True])
@pytest.mark.parametrize("program_writes,mission_writes", [(False, False), (True, False), (False, True), (True, True)])
def test_runner_owns_mission_context_and_write_consent(
    tmp_path: Path, monkeypatch, replay: bool, program_writes: bool, mission_writes: bool
) -> None:
    from harness.core import runner as rmod

    captured: dict[str, Any] = {}

    def boom(*cmd: Any, **kw: Any):
        captured["cmd"] = list(cmd)
        captured["env"] = kw.get("env") or {}
        raise FileNotFoundError("stop before spawning")

    monkeypatch.setattr(rmod.asyncio, "create_subprocess_exec", boom)
    runner, _ev = _runner(tmp_path, None)
    monkeypatch.delenv("REDLOOM_HTTP_REPLAY_ENABLED", raising=False)
    runner.config.http_replay_enabled = replay
    runner.config.http_program_writes = program_writes
    runner.config.http_mission_writes = mission_writes
    action = PlannedAction(
        hypothesis_id=1, component="auth_fuzz", tool="autorize_engine",
        target="https://www.decathlon.pl",
        args=["--mode", "status", "--mission-dir", "/fixture/other", "--mission-id=other", "--allow-write"],
    )
    asyncio.run(runner.execute("m-fix", 1, action))
    cmd = captured["cmd"]
    assert cmd[cmd.index("--mission-dir") + 1] == str(runner.store.mission_dir)
    assert cmd[cmd.index("--mission-id") + 1] == "m-fix"
    assert "/fixture/other" not in cmd and "--mission-id=other" not in cmd
    assert ("--allow-write" in cmd) == (program_writes and mission_writes)
    assert cmd[-1] == "https://www.decathlon.pl"
    assert (captured["env"].get("REDLOOM_HTTP_REPLAY_ENABLED") == "1") == replay
    oast_args = runner._runner_owned_args(
        runner.adapters.get("oast_daemon"), ["--tools-root=/fixture/other", "--mode", "events"]
    )
    assert all("/fixture/other" not in arg for arg in oast_args)
    runner.tools_root = tmp_path / "trusted-tools"
    oast_args = runner._runner_owned_args(
        runner.adapters.get("oast_daemon"), ["--tools-root", "/fixture/other"]
    )
    assert oast_args[oast_args.index("--tools-root") + 1] == str(runner.tools_root)


def test_replay_probes_declare_their_needs() -> None:
    """Mission-context wiring is a declared capability, not a tool-name special case."""
    from harness.adapters.auth import AuthFuzzAdapter
    from harness.adapters.authz import AutorizeEngineAdapter
    from harness.adapters.race import RaceEngineAdapter

    assert AutorizeEngineAdapter.requires_mission_context is True
    assert RaceEngineAdapter.requires_mission_context is True
    for cls in (AuthFuzzAdapter, AutorizeEngineAdapter, RaceEngineAdapter):
        assert cls.auto_grant_write is True
        assert "--allow-write" in cls.allowed_bool_flags
    for cls in (AutorizeEngineAdapter, RaceEngineAdapter):
        for flag in ("--mission-dir", "--mission-id"):
            assert flag in cls.allowed_value_flags, f"{cls.name} would drop {flag}"


# --- 11. Precondition fast-skip: proven-false mission facts suppress a provably empty call ---


def test_oast_poll_with_nothing_to_match_is_skipped_without_spawning(tmp_path: Path) -> None:
    """A contract need suppresses a try only when mission facts PROVE it can yield nothing.

    Regression guard for the live runs that spent iterations on `oast_daemon --mode poll` while no
    canary had been minted and no listener was running -- a verdict knowable from local state, which
    the orchestrator now gets without charging a campaign iteration.
    """
    calls: list[list[str]] = []

    async def executor(adapter, target, args, timeout_s):
        calls.append(list(args))
        return (0, json.dumps({"signals": {"events_seen": 0}, "candidate_findings": []}), "", False)

    runner, _ev = _runner(tmp_path, executor)

    def action(*args: str) -> PlannedAction:
        return PlannedAction(
            hypothesis_id=1,
            component="oob",
            tool="oast_daemon",
            target="https://www.decathlon.pl",
            args=list(args),
        )

    # Proven dead listener AND nothing registered: a poll is empty by construction.
    runner.runtime_facts = {"oast_listener_live": False, "oast_canaries_registered": False}
    res, _h, special = asyncio.run(runner.execute("m-fix", 1, action("--mode", "poll", "--budget-s", "5")))
    assert special == "PRECONDITION_UNMET"
    assert res.error_kind == "PRECONDITION_UNMET"
    assert "oast_listener_live" in res.summary_text
    assert calls == [], "the skip must not spawn a process"

    # The mode that STARTS the listener is never skipped, or the dead fact would stay permanent.
    _res, _h, special = asyncio.run(runner.execute("m-fix", 2, action("--mode", "daemon", "--stay")))
    assert special is None and len(calls) == 1

    # One unknown fact is not a proof: an unreadable/absent registry leaves the poll running.
    runner.runtime_facts = {"oast_canaries_registered": False}
    _res, _h, special = asyncio.run(
        runner.execute("m-fix", 3, action("--mode", "poll", "--budget-s", "5", "--stealth"))
    )
    assert special is None and len(calls) == 2

    # A live listener can already hold stored callbacks, so events must still be collected.
    runner.runtime_facts = {"oast_listener_live": True, "oast_canaries_registered": False}
    _res, _h, special = asyncio.run(runner.execute("m-fix", 4, action("--mode", "events")))
    assert special is None and len(calls) == 3

    codes = {r["event_code"] for r in _read(tmp_path / "events.jsonl")}
    assert "PRECONDITION_UNMET_SKIP" in codes
