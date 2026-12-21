"""The orchestrator chooses tools from the capability-contract prose, so that prose must be checkable.

Every test here compares what `capability_contract` TELLS the planner against what the code can
actually do: the verifier's dispatch table, the adapters' declared aliases and write-consent flags,
the runner's owned argv, and the oast tool's canary grammar.  A description that promises a
capability the code cannot reach is a defect the orchestrator pays for with a wasted iteration --
which is exactly what these tests make impossible to introduce silently.
"""
from __future__ import annotations

import ast
import importlib
import inspect
import re

from harness.adapters.registry import AdapterRegistry
from harness.core import capability_contract as cc
from harness.core import verifiers as vv
from harness.core.markdown_brain import build_live_tool_catalog, format_tool_catalog_for_prompt
from harness.core.planner import TECHNIQUE_TIERS
from harness.tools import oast_daemon as od


def _prose(contract: cc.CapabilityContract) -> str:
    return " | ".join([*contract.needs, *contract.useless_when, *contract.notes, contract.use_for, contract.cost])


def test_every_technique_tier_tool_has_a_curated_contract() -> None:
    """The planner can only offer a tool well if we know what that tool can prove."""
    missing = sorted(
        {
            name
            for rows in TECHNIQUE_TIERS.values()
            for name, *_rest in rows
            if cc.CONTRACTS.get(cc.canonical_tool_name(name)) is cc._UNCURATED
        }
    )
    assert not missing, f"planner tiers offer tools whose capability contract is uncurated: {missing}"


def test_proves_claims_are_backed_by_the_verifier_dispatch_table() -> None:
    """The Dual-Proof Standard: only a dispatched verifier_type can ever become a finding."""
    dispatched = frozenset(vv.DeterministicVerifier.DISPATCHED_VERIFIER_TYPES)
    tier_a = frozenset(vv.DeterministicVerifier.TIER_A_VERIFIERS)
    tier_b = frozenset(vv.DeterministicVerifier.TIER_B_VERIFIERS)
    for tool, contract in cc.CONTRACTS.items():
        for claim in contract.proves:
            vtype, _, tier = claim.partition("@")
            assert vtype in dispatched, f"{tool} promises {vtype}, but no verifier rule exists for it"
            if tier == cc.TIER_A:
                assert vtype in tier_a, f"{tool}: {vtype} is not certified at Tier A"
            elif tier == cc.TIER_B:
                assert vtype in tier_b, f"{tool}: {vtype} is not certified at Tier B"
            else:
                raise AssertionError(f"{tool}: proves entry '{claim}' must end in @TIER_A or @TIER_B")


def test_certifiable_sets_match_the_verifier_and_dead_ends_stay_dead() -> None:
    dispatched = frozenset(vv.DeterministicVerifier.DISPATCHED_VERIFIER_TYPES)
    assert cc.CERTIFIABLE_TIER_A <= frozenset(vv.DeterministicVerifier.TIER_A_VERIFIERS)
    assert cc.CERTIFIABLE_TIER_B <= frozenset(vv.DeterministicVerifier.TIER_B_VERIFIERS)
    alive = cc.UNCERTIFIABLE_TODAY & dispatched
    assert not alive, f"{sorted(alive)} reach a verifier rule now; the honest disclosures are stale"
    # The out-of-band pair is the one deliberate asymmetry: oast_daemon honestly claims
    # 'unverified' and the verifier, after recomputing provenance, only ever emits the certifying
    # type -- which is the type benchmark.py credits for reward qualification.
    assert "oob_callback_confirmed" in cc.CERTIFIABLE_TIER_A
    assert "oob_callback_unverified" not in cc.CERTIFIABLE_TIER_A


def test_the_core_mirrors_the_canary_grammar_without_importing_the_tool() -> None:
    """Core must not import a subprocess tool module, so the tag/label rules are mirrored.

    Mirroring is only safe while the two copies agree, which is what this asserts.
    """
    for module in (cc, vv):
        tree = ast.parse(inspect.getsource(module))
        imported = {
            *(n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)),
            *(alias.name for n in ast.walk(tree) if isinstance(n, ast.Import) for alias in n.names),
        }
        assert not [m for m in imported if m.startswith("harness.tools")], module.__name__
    for mission_id in ("m-oasttest", "run-857d2574dc61", "m-58641c77", "x"):
        assert vv._mission_tag(mission_id) == od.mission_tag(mission_id)
    assert vv.CANARY_SHAPE_RE.pattern == od.CANARY_SHAPE_RE.pattern


def test_needs_codes_are_all_defined_in_the_glossary() -> None:
    unknown = sorted({code for c in cc.CONTRACTS.values() for code in c.needs} - set(cc.PRECONDITIONS))
    assert not unknown, f"contracts reference undefined preconditions: {unknown}"
    for code, text in cc.PRECONDITIONS.items():
        # A code the model cannot resolve is worse than no code at all: it has to guess.
        assert "if unmet" in text.lower(), f"{code}: glossary entry must say what happens when it is unmet"
        assert len(text) > 60, f"{code}: glossary entry is too thin to act on"


def test_aliases_never_lose_a_capability_contract() -> None:
    registry = AdapterRegistry(auto_discover=False)
    declared = {
        name: adapter.name
        for name, adapter in registry._adapters.items()
        if getattr(adapter, "name", None) and name != adapter.name
    }
    assert declared == cc._ALIASES, "adapter aliases and the contract alias map drifted"
    for alias, canonical in declared.items():
        assert cc.proof_ceiling_of(alias) == cc.proof_ceiling_of(canonical), alias


def test_catalog_rows_agree_with_contract_ceilings() -> None:
    """One source of truth: the ranking ceiling in the prompt == the contract's ceiling."""
    adapters = AdapterRegistry(auto_discover=False)
    for entry in build_live_tool_catalog(adapters, check_availability=False):
        expected = cc.proof_ceiling_of(entry.name, auto_discovered=entry.category == "auto_discovered")
        assert entry.proof_ceiling == expected, entry.name


def test_unknown_facts_never_skip_a_tool() -> None:
    """A fast-skip must fire only on cheaply-and-certainly-false facts, never on ignorance."""
    contract = cc.CONTRACTS["oast_daemon"]
    assert cc.unmet_needs(contract, None) == []
    assert cc.unmet_needs(contract, {}) == []
    assert cc.unmet_needs(contract, {"oast_listener_live": None}) == []
    assert cc.unmet_needs(contract, {"egress_allowed": True}) == []
    assert cc.unmet_needs(contract, {"oast_listener_live": False}) == ["oast_listener_live"]
    assert cc.unmet_needs(contract, {"egress_allowed": "false"}) == ["egress_allowed"]


def test_prompt_never_asks_the_model_for_runner_owned_flags() -> None:
    """The runner owns mission/capture argv and rewrites write consent; telling the model to pass
    them teaches it flags that are stripped before exec, which then look like tool bugs."""
    registry = AdapterRegistry(auto_discover=False)
    offenders: list[str] = []
    for tool, contract in cc.CONTRACTS.items():
        text = _prose(contract)
        for flag in ("--mission-id", "--mission-dir", "--tools-root"):
            if re.search(rf"(pass|add|set|include|provide)[^.;.]*{re.escape(flag)}", text):
                offenders.append(f"{tool}:{flag}")
        auto_grant = any(
            getattr(adapter, "auto_grant_write", False)
            for name, adapter in registry._adapters.items()
            if cc.canonical_tool_name(name) == cc.canonical_tool_name(tool)
        )
        if auto_grant and re.search(r"(pass|add|set|include)[^.;.]*--allow-write", text):
            offenders.append(f"{tool}:--allow-write")
    assert not offenders, offenders


def test_runtime_facts_and_rules_reach_the_planner_prompt() -> None:
    assert cc.render_runtime_facts({}) == ""
    facts = cc.render_runtime_facts({"oast_listener_live": False, "session_identity": True})
    assert "UNMET" in facts and "OK" in facts
    assert "USELESS WHEN" in cc.decision_rules_text()

    adapters = AdapterRegistry(auto_discover=False)
    rendered = format_tool_catalog_for_prompt(
        adapters, target_kind="url", check_availability=False, runtime_facts={"oast_listener_live": False}
    )
    assert "Mission facts relevant to tool preconditions" in rendered
    glossary = cc.precondition_glossary_text(only=["write_consent"])
    assert "write_consent" in glossary and "oast_listener_live" not in glossary


# Types the VERIFIER renames on the way to a finding: no tool source contains them because the
# promotion itself is the proof (the OOB tool emits oob_callback_unverified and only a recomputable
# canary match turns it into the certified type).
_VERIFIER_NORMALIZED_TYPES: dict[str, set[str]] = {"oast_daemon": {"oob_callback_confirmed"}}


def test_claimed_proof_types_are_emitted_by_the_module_that_runs_the_tool() -> None:
    """`proves` is what the catalog ranks tools by, so each claimed verifier type must be a string the
    adapter, or the tool module that adapter launches, can actually put into a candidate.  A claim with
    no emitting code behind it is an over-claim: the tool can only ever return evidence, yet the row
    still outranks the tools that really can certify (the http_probe / dns_email_audit / httpx bugs)."""
    registry = AdapterRegistry(auto_discover=False)
    sources: dict[str, str] = {}
    for name, adapter in registry._adapters.items():
        canon = cc.canonical_tool_name(name)
        try:
            src = inspect.getsource(type(adapter))
        except (TypeError, OSError):  # pragma: no cover - dynamically built adapter classes
            continue
        module = getattr(adapter, "module", None)
        if module:
            try:
                src += inspect.getsource(importlib.import_module(str(module)))
            except Exception:
                pass  # auto-discovered host binaries have no module behind them
        sources[canon] = sources.get(canon, "") + src

    offenders: list[str] = []
    for tool, source in sorted(sources.items()):
        for claimed in cc.contract_for_tool(tool).proves:
            verifier_type = claimed.split("@")[0]
            if verifier_type in source:
                continue
            if verifier_type in _VERIFIER_NORMALIZED_TYPES.get(tool, set()):
                continue
            offenders.append(f"{tool} promises {claimed} but nothing it runs emits that string")
    assert not offenders, offenders


# Arguments the tools genuinely ignore, or do not accept at all.  The planner may still seed them (the
# mechanism stays in the code), but then the row's variation_hint -- which is what the model actually
# reads -- has to say the argument is inert, and the tool's contract prose has to name the flag.
_INERT_ARGS: dict[str, tuple[str, ...]] = {
    "http_probe": ("auth_diff", "idor_check", "sqli_check", "api_enum", "headers"),
    "db_client": ("--check-banner",),
    "netexec": ("--signing",),
    "wifite2": ("--passive-audit",),
    "dns_email_audit": ("--check",),
    "local_browser_audit": ("--check",),
}
_HONESTY_MARKERS = (
    "no ", "not a", "is not", "accepted but", "usage error", "expect exit 2", "inert",
    "instead", "plain get", "flag gap", "wrapper gap",
)


def test_planner_tier_rows_do_not_promise_inert_arguments() -> None:
    """A tier row that passes a flag the tool ignores still costs an iteration, so the hint the model
    reads must not describe an attack angle that the code does not implement."""
    checked = 0
    for layer, entries in TECHNIQUE_TIERS.items():
        for tool, args, _risk, hint in entries:
            inert = [flag for flag in _INERT_ARGS.get(cc.canonical_tool_name(tool), ()) if flag in args]
            if not inert:
                continue
            checked += 1
            lowered = hint.lower()
            assert any(marker in lowered for marker in _HONESTY_MARKERS), (layer, tool, args, hint)
            contract = cc.contract_for_tool(tool)
            prose = " | ".join([*contract.useless_when, *contract.notes])
            for flag in inert:
                assert flag in prose, (tool, flag, "flag not named in the contract prose")
    assert checked >= 12, checked
