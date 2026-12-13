"""Regression tests for every issue uncovered in the live session audit (m-ed28bdd2):

1. Anti-hijack grounding guard: never silently hijack an unrelated historical vault bounty
   (e.g. BP-0004 / app.intothecryptoverse.com) when operator says "Start execution of this bounty program".
2. Natural-language bounty documentation, assisted draft completion, Polish hack.cert.pl
   wildcard/payout extraction, and natural-language launch confirmation.
3. ScopeGuard wildcard domain handling (`*.komunikator.narodowy.gov.pl`).
4. HttpProbeAdapter flag/URL deduplication, httpx `-tls` -> `-tls-grab`, katana `-kf` repair,
   exact rejected-flag extraction in `derive_negative_constraint`, and `classify_error` accuracy.
5. 128 GB RAM ResourceGuard thresholds (5+ GB free at ~95.8% used stays GREEN with concurrency=3).
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from harness.adapters.base import ToolAdapter
from harness.adapters.web import HttpProbeAdapter, ReconWebAdapter
from harness.config import HarnessConfig, ResourceGuardConfig
from harness.core.autoresearch import derive_negative_constraint
from harness.core.bounty_docs import BountyProgramLibrary, _extract_deterministic_from_json
from harness.core.chat_agent import OperatorChatAgent
from harness.core.profile_library import ProfileLibrary
from harness.core.resource_guard import ResourceGuard
from harness.core.runner import ToolRunner
from harness.models import Allowlist, ResourceState
from harness.policy.audit import AuditLogger
from harness.policy.scope_guard import ScopeGuard, ScopeViolationError


class _HallucinatingRouter:
    """Fake LLM router that always tries to hijack 'this bounty program' to BP-0004."""

    def __init__(self) -> None:
        self.config = SimpleNamespace(base_url="http://127.0.0.1:8080/v1")
        self.role_assignments = {"orchestrator": "qwen3.8-flash-next-uncensored"}
        self.single_model_mode = False
        self.last_user_payload = ""

    def get_model_for_role(self, role: str) -> str:
        return "qwen3.8-flash-next-uncensored"

    def get_cached_models(self) -> list[dict]:
        return [{"id": "qwen3.8-flash-next-uncensored", "loaded": True}]

    def get_parallel_capacity(self) -> dict:
        return {"max_parallel_llm_instances": 2, "max_parallel_agents": 4, "slots_per_llm": 2}

    def is_refusal(self, text: str) -> bool:
        return False

    async def chat(self, *, role: str, messages: list[dict], **kwargs):
        if messages:
            self.last_user_payload = str(messages[-1].get("content", ""))
        content = '{"intent": "start_bounty_mission", "bounty_id": "BP-0004", "target": "", "reason": "guessed"}'
        return SimpleNamespace(
            content=content,
            parsed_json={
                "intent": "start_bounty_mission",
                "bounty_id": "BP-0004",
                "target": "",
                "reason": "guessed",
            },
        )


def _seed_bp0004(bounty_lib: BountyProgramLibrary) -> None:
    import json

    stem = "BP-0004-dashboard-itc"
    meta = {
        "bounty_id": "BP-0004",
        "slug": "dashboard-itc",
        "file_stem": stem,
        "program_name": "Dashboard | ITC",
        "organization": "app.intothecryptoverse.com",
        "platform": "app.intothecryptoverse.com",
        "source_url": "https://app.intothecryptoverse.com",
        "reward_summary": "Custom Bounty Award",
        "operator_objective": "Escalate lite -> pro",
        "in_scope_targets": [{"asset": "https://app.intothecryptoverse.com", "asset_type": "url", "tier": "primary", "notes": ""}],
        "qualifying_findings": [],
        "must_not_do": ["Stay in scope."],
        "test_accounts": [],
        "last_updated": "2026-12-13T00:10:28Z",
    }
    md_path = bounty_lib.dir / f"{stem}.md"
    meta_path = bounty_lib.dir / f"{stem}.meta.json"
    md_path.write_text("# [BP-0004] Dashboard | ITC\n", encoding="utf-8")
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")


@pytest.mark.asyncio
async def test_anti_hijack_refuses_ungrounded_bp0004_on_this_bounty_program(tmp_path: Path) -> None:
    """When operator says 'Start execution of this bounty program', NEVER hijack BP-0004."""
    cfg = HarnessConfig()
    vault = tmp_path / "vault"
    prof_lib = ProfileLibrary(vault / "profiles", repo_dir=vault, auto_sync=False)
    bounty_lib = BountyProgramLibrary(vault / "bounties", profile_library=prof_lib)
    _seed_bp0004(bounty_lib)

    router = _HallucinatingRouter()
    guard = ResourceGuard(cfg.resource_guard, memory_reader=lambda: (123.5, 6.5, 94.7))
    agent = OperatorChatAgent(
        config=cfg,
        router=router,  # type: ignore[arg-type]
        resource_guard=guard,
        tools_root=tmp_path / "tools",
        profile_library=prof_lib,
        bounty_library=bounty_lib,
    )

    res = await agent.handle_message("Start execution of this bounty program. Get me the financial rewards.")
    assert res.should_start_mission is False
    assert res.intent == "clarify_mission"
    assert "intothecryptoverse" not in res.detected_target
    assert res.metadata.get("rejected_ungrounded_bounty_id") == "BP-0004"
    assert "recent_chat_turns" in router.last_user_payload


@pytest.mark.asyncio
async def test_natural_language_bounty_doc_assisted_draft_and_launch_mszyfr(tmp_path: Path) -> None:
    """Natural-language bounty doc -> assisted paste -> vault save -> natural launch on mSzyfr."""
    cfg = HarnessConfig()
    vault = tmp_path / "vault"
    prof_lib = ProfileLibrary(vault / "profiles", repo_dir=vault, auto_sync=False)
    bounty_lib = BountyProgramLibrary(vault / "bounties", profile_library=prof_lib)
    _seed_bp0004(bounty_lib)

    router = _HallucinatingRouter()
    guard = ResourceGuard(cfg.resource_guard, memory_reader=lambda: (123.5, 6.5, 94.7))
    agent = OperatorChatAgent(
        config=cfg,
        router=router,  # type: ignore[arg-type]
        resource_guard=guard,
        tools_root=tmp_path / "tools",
        profile_library=prof_lib,
        bounty_library=bounty_lib,
    )

    # Turn 1: Natural-language doc request where remote fetch fails -> opens pending_bounty_draft
    failed_fetch = AsyncMock(return_value={"ok": False, "source": "html", "blocked_by_antibot": False, "text": "", "title": "", "error": "HTTP 429"})
    with patch("harness.core.bounty_docs.fetch_bounty_page", failed_fetch):
        t1 = await agent.handle_message("Document this bounty program: https://hack.cert.pl/programs/mszyfr/mszyfr/editions/2")
    assert t1.intent == "create_bounty_document"
    assert agent.pending_bounty_draft is not None
    assert "hack.cert.pl" in agent.pending_bounty_draft["url"]

    # Turn 2: Operator helps by pasting policy details -> saves BP-0005 to vault and sets confirmation
    mszyfr_text = (
        "mSzyfr Bug Bounty\n"
        "| Poziom i nagroda | Niska | Średnia | Wysoka\n"
        "| Nagroda | 300-4000 | 4500-9000 | 10000-20000\n"
        "Zakres systemów\n"
        "*.komunikator.narodowy.gov.pl\n"
        "Nie udostępniamy dedykowanych kont w serwisach na potrzeby testowania.\n"
    )
    with patch("harness.core.bounty_docs.fetch_bounty_page", failed_fetch):
        t2 = await agent.handle_message(mszyfr_text)
    assert t2.intent == "create_bounty_document"
    assert agent.pending_bounty_draft is None
    assert t2.metadata.get("bounty_id") == "BP-0005"
    assert t2.detected_target == "https://komunikator.narodowy.gov.pl"
    assert agent.last_session_bounty_id == "BP-0005"
    assert agent.pending_bounty_confirmation is not None
    assert (vault / "bounties").glob("BP-0005-*.md")

    # Turn 3: Operator asks to execute THIS bounty program -> launches mSzyfr, NOT BP-0004!
    t3 = await agent.handle_message("Start execution of this bounty program. Get me the financial rewards.")
    assert t3.should_start_mission is True
    assert t3.detected_target == "https://komunikator.narodowy.gov.pl"
    assert "*.komunikator.narodowy.gov.pl" in t3.detected_hosts
    assert t3.metadata.get("bounty_id") == "BP-0005"
    assert "intothecryptoverse" not in t3.detected_target


def test_polish_hack_cert_pl_wildcard_and_payout_extraction() -> None:
    text = (
        "mSzyfr\n"
        "Nagrody\n"
        "| | Poziom i nagroda | Niska | Średnia | Wysoka\n"
        "| Nagroda | 300-4000 | 4500-9000 | 10000-20000\n"
        "Zakres systemów\n"
        "*.komunikator.narodowy.gov.pl\n"
    )
    spec = _extract_deterministic_from_json(
        "https://hack.cert.pl/programs/mszyfr/mszyfr/editions/2",
        "Hack.cert.pl (CERT Polska)",
        {},
        text,
    )
    assets = [x["asset"] for x in spec["in_scope_targets"]]
    assert "*.komunikator.narodowy.gov.pl" in assets
    assert len(spec["qualifying_findings"]) == 3
    assert "300-4000 PLN" in spec["qualifying_findings"][0]["reward_amount"]
    assert "10000-20000 PLN" in spec["qualifying_findings"][2]["reward_amount"]


def test_scope_guard_wildcard_domain_in_hosts_and_domains(tmp_path: Path) -> None:
    allowlist = Allowlist(
        mission_id="m-wc",
        owner_type="own_environment",
        written_authorization_ref="operator-chat-turn",
        hosts=["*.komunikator.narodowy.gov.pl"],
    )
    guard = ScopeGuard(allowlist, AuditLogger(tmp_path / "audit.jsonl"))
    d1 = guard.authorize(tool="http_probe", target="https://komunikator.narodowy.gov.pl", args=[])
    d2 = guard.authorize(tool="httpx", target="https://api.komunikator.narodowy.gov.pl", args=[])
    assert d1.allowed and d2.allowed
    with pytest.raises(ScopeViolationError):
        guard.authorize(tool="http_probe", target="https://app.intothecryptoverse.com", args=[])


def test_http_probe_adapter_no_duplicate_positional_target_and_graphql_flags() -> None:
    adapter = HttpProbeAdapter()
    cmd, _ = adapter.build_command(
        "https://app.intothecryptoverse.com",
        [
            "https://app.intothecryptoverse.com/api/graphql",
            "--method",
            "POST",
            "--header",
            "Content-Type: application/json",
            "--body",
            '{"query":"{ __typename }"}',
        ],
    )
    # Must NOT append base target a second time when subpath URL is already provided
    assert cmd.count("https://app.intothecryptoverse.com") == 0
    assert "https://app.intothecryptoverse.com/api/graphql" in cmd
    assert "--data" in cmd
    assert "--body" not in cmd

    # Orphaned mode token normalized cleanly
    cmd2, _ = adapter.build_command("https://app.intothecryptoverse.com", ["idor_check", "--attempt", "2"])
    assert "--mode" in cmd2 and "idor_check" in cmd2
    assert cmd2[-1] == "https://app.intothecryptoverse.com"


def test_httpx_tls_rewrite_katana_kf_repair_and_classify_error() -> None:
    httpx_adapter = ReconWebAdapter()
    cmd, _ = httpx_adapter.build_command("https://example.com", ["-u", "https://example.com", "-tls", "-silent"])
    assert "-tls-grab" in cmd
    assert "-tls" not in cmd

    repaired_katana = ToolRunner._deterministic_flag_repair(
        "katana",
        ["-u", "https://example.com", "-jc", "-kf", "mm", "-silent"],
        'invalid value "mm" for flag -kf: allowed values are , all, robotstxt, sitemapxml',
    )
    assert repaired_katana is not None
    assert repaired_katana[repaired_katana.index("-kf") + 1] == "all"

    # Healthy exit_code=0 page mentioning cloudflare/rate limit must NOT be RATE_LIMITED
    assert ToolAdapter.classify_error(0, "Protected by cloudflare; see rate limit policy", "") == ""
    assert ToolAdapter.classify_error(0, "HTTP/1.1 429 Too Many Requests", "") == "RATE_LIMITED"
    assert ToolAdapter.classify_error(2, 'invalid value "mm" for flag -kf', "") == "SYNTAX_ERR"


def test_derive_negative_constraint_parses_exact_offending_flag() -> None:
    c1 = derive_negative_constraint(
        outcome_class="SYNTAX_OR_ENV_ERR",
        error_kind="SYNTAX_ERR",
        tool="katana",
        args=["-u", "https://example.com", "-kf", "mm"],
        stdout='invalid value "mm" for flag -kf: allowed values are , all',
    )
    assert c1 is not None and c1[0] == "BAD_FLAG" and c1[1] == "tool=katana flag=-kf"

    c2 = derive_negative_constraint(
        outcome_class="SYNTAX_OR_ENV_ERR",
        error_kind="SYNTAX_ERR",
        tool="httpx",
        args=["-u", "https://example.com", "-tls"],
        stdout="flag provided but not defined: -tls",
    )
    assert c2 is not None and c2[0] == "BAD_FLAG" and c2[1] == "tool=httpx flag=-tls"

    # Duplicate positional URL error must NOT poison --mode or emit empty flag=
    c3 = derive_negative_constraint(
        outcome_class="SYNTAX_OR_ENV_ERR",
        error_kind="SYNTAX_ERR",
        tool="http_probe",
        args=["--mode", "idor", "https://example.com/a"],
        stderr="http_probe.py: error: unrecognized arguments: https://example.com",
    )
    assert c3 is None


def test_resource_guard_128gb_rig_stays_green_at_5gb_free() -> None:
    cfg = ResourceGuardConfig()
    guard = ResourceGuard(cfg, memory_reader=lambda: (123.47, 5.2, 95.8))
    snap = guard.sample_memory()
    assert snap.state == ResourceState.GREEN
    assert guard.max_concurrency(snap) == 3
