"""Pre-Execution Bounty Intelligence Intake & Karpathy-Ratchet Iterative Plan Refiner.

Implements the structured pre-execution workflow for bug bounty assessments:
  1. Consolidate all knowns (attached .md bounty brief, vault BP-XXXX record,
     existing target APP profile, operator notes, and test accounts).
  2. Enforce bounty guardrails (out-of-scope exclusions, prohibited actions,
     rate-limit / User-Agent constraints) before active probes run.
  3. After Phase-0 initial profiling creates the initial target .md profile,
     run a Karpathy autoresearch-style Keep/Discard ratchet loop over the
     assessment plan and tool/secondary-harness selection (`plan_results.tsv`
     via `ResultsLedger`):
       - Round 1: Establish scored baseline plan (KEEP).
       - Rounds 2..N: Propose candidate plan mutations (LLM critique + gap
         analysis), score against the deterministic 6-axis rubric, KEEP only
         strictly higher-scoring mutations, DISCARD regressions (reverts to
         best_plan and records negative planning constraints so later rounds
         never repeat failed mutations).
"""

from __future__ import annotations

import copy
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

from harness.core.autoresearch import ResultsLedger
from harness.core.markdown_brain import MarkdownBrain
from harness.core.profile_library import BOUNTY_ID_RE, SECONDARY_HARNESS_NAMES
from harness.llm.router import LlamaSwapRouter


PLAN_RESULTS_TSV_NAME = "plan_results.tsv"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# Mapping from bounty qualifying vulnerability keywords -> coverage layers & preferred tools/harnesses
QUALIFYING_TO_LAYERS: list[tuple[tuple[str, ...], str, list[str], list[str], float]] = [
    (
        ("idor", "bola", "broken object", "access control", "privilege escalation", "auth bypass", "authentication", "authorization", "session", "jwt", "oauth", "account takeover", "mass assignment", "business logic", "checkout", "payment", "open redirect", "redirect", "tier escalation", "privilege"),
        "auth_fuzz",
        ["auth_fuzz", "http_probe", "arjun"],
        ["strix", "shannon"],
        98.0,
    ),
    (
        ("race condition", "toctou", "time of check", "double spend", "double booking", "concurrent request", "race"),
        "race",
        ["race_engine", "http_probe"],
        ["strix"],
        91.0,
    ),
    (
        ("rest api", "api enumeration", "api security", "api endpoint", "broken object level", "object level authorization", "mass assignment", "graphql"),
        "web_api",
        ["ffuf", "arjun", "http_probe", "httpx"],
        ["strix"],
        90.0,
    ),
    (
        ("sql injection", "sqli", "nosql", "database injection", "orm injection"),
        "web_sqli",
        ["sqlmap", "http_probe", "arjun"],
        ["strix"],
        96.0,
    ),
    (
        ("xss", "cross-site scripting", "dom xss", "stored xss", "reflected xss", "ssti", "template injection", "crlf", "html injection", "csrf", "xsrf", "cross-site request forgery"),
        "web_xss",
        ["dalfox", "http_probe", "arjun"],
        ["strix", "shannon"],
        92.0,
    ),
    (
        ("ssrf", "server-side request", "rce", "remote code execution", "command injection", "xxe", "deserialization", "path traversal", "lfi", "file inclusion", "cve", "known vulnerability"),
        "web_cve",
        ["nuclei", "httpx", "http_probe"],
        ["strix", "shannon"],
        97.0,
    ),
    (
        ("subdomain", "takeover", "cloud", "s3", "bucket", "firebase", "supabase", "graphql", "exposed", "api key", "secret", "origin ip", "misconfiguration"),
        "surface_exposure",
        ["surface_exposure", "httpx", "nuclei"],
        ["strix"],
        93.0,
    ),
    (
        ("admin", "portal", "helpdesk", "panel", "registration", "debug", "swagger", "openapi", "endpoint", "hidden"),
        "side_door",
        ["side_door", "ffuf", "httpx", "arjun"],
        ["strix"],
        90.0,
    ),
    (
        ("rate limit", "exhaustion", "quota", "unbounded", "resource consumption"),
        "api_exhaustion",
        ["api_exhaustion", "http_probe"],
        [],
        82.0,
    ),
    (
        ("tls", "ssl", "certificate", "cipher", "crypto", "encryption"),
        "tls",
        ["testssl", "http_probe"],
        [],
        78.0,
    ),
    (
        ("network", "port", "service", "smb", "ssh", "rdp", "iot", "router", "firmware", "device"),
        "network",
        ["nmap", "device_identity", "netexec", "smbmap"],
        [],
        88.0,
    ),
    (
        ("source", "code", "sast", "dependency", "supply chain", "hardcoded", "secret"),
        "code_sast",
        ["semgrep", "gitleaks", "trivy"],
        ["vulnhuntr", "stride_gpt"],
        86.0,
    ),
]

# Prohibited action keywords -> coverage layers that MUST be excluded when the program bans them
PROHIBITED_TO_EXCLUDED_LAYERS: list[tuple[tuple[str, ...], list[str], str]] = [
    (
        ("dos", "ddos", "denial of service", "denial-of-service", "flood", "resource exhaustion", "stress test", "load test", "rate limit exhaustion"),
        ["api_exhaustion"],
        "Program policy prohibits Denial-of-Service / resource exhaustion testing",
    ),
    (
        ("social engineering", "phishing", "vishing", "smishing", "physical", "employees"),
        ["account_takeover"],
        "Program policy prohibits social engineering / phishing",
    ),
    (
        ("brute force", "brute-force", "credential stuffing", "password spraying"),
        [],
        "Program policy prohibits brute-force / credential stuffing",
    ),
    (
        ("wifi", "wireless", "deauth"),
        ["wifi"],
        "Program policy prohibits wireless / WiFi attacks",
    ),
]


@dataclass
class BountyBriefContext:
    """Normalized intelligence & guardrails extracted from a bounty brief and vault records."""

    bounty_id: str = ""
    program_name: str = ""
    platform: str = ""
    source_url: str = ""
    reward_summary: str = ""
    in_scope_targets: list[str] = field(default_factory=list)
    out_of_scope_targets: list[str] = field(default_factory=list)
    qualifying_findings: list[str] = field(default_factory=list)
    non_qualifying: list[str] = field(default_factory=list)
    must_not_do: list[str] = field(default_factory=list)
    reward_table: list[dict[str, str]] = field(default_factory=list)
    test_accounts: list[dict[str, Any]] = field(default_factory=list)
    required_user_agent: str = ""
    max_rps_hint: float | None = None
    raw_sources: list[str] = field(default_factory=list)

    @property
    def has_bounty_rules(self) -> bool:
        return bool(
            self.bounty_id
            or self.program_name
            or self.qualifying_findings
            or self.must_not_do
            or self.reward_table
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "bounty_id": self.bounty_id,
            "program_name": self.program_name,
            "platform": self.platform,
            "source_url": self.source_url,
            "reward_summary": self.reward_summary,
            "in_scope_targets": list(self.in_scope_targets),
            "out_of_scope_targets": list(self.out_of_scope_targets),
            "qualifying_findings": list(self.qualifying_findings),
            "non_qualifying": list(self.non_qualifying),
            "must_not_do": list(self.must_not_do),
            "reward_table": list(self.reward_table),
            "test_accounts_count": len(self.test_accounts),
            "required_user_agent": self.required_user_agent,
            "max_rps_hint": self.max_rps_hint,
            "raw_sources": list(self.raw_sources),
        }


def _extract_bullets(section_text: str, limit: int = 30) -> list[str]:
    items: list[str] = []
    for raw_ln in section_text.splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith("|---") or ln.startswith("#"):
            continue
        if ln.startswith(("- ", "* ", "• ")):
            val = re.sub(r"^[-*•]\s+", "", ln).strip()
            val = re.sub(r"^\[[ xX]\]\s+", "", val).strip()
            if val and not val.startswith("_") and val not in items:
                items.append(val[:260])
        elif ln.startswith("|") and ln.endswith("|"):
            cols = [c.strip().strip("`") for c in ln.strip("|").split("|")]
            if cols and cols[0].lower() not in ("asset", "severity", "tier", "role", "target", "category", "finding"):
                joined = " — ".join(c for c in cols if c and c != "-")
                if joined and joined not in items:
                    items.append(joined[:260])
        if len(items) >= limit:
            break
    return items


def parse_bounty_markdown(md_text: str, filename: str = "") -> BountyBriefContext:
    """Parse a redloom or freeform bug bounty .md file into a BountyBriefContext."""
    ctx = BountyBriefContext()
    if filename:
        ctx.raw_sources.append(filename)
    if not md_text or not md_text.strip():
        return ctx

    m_id = BOUNTY_ID_RE.search(filename or "") or BOUNTY_ID_RE.search(md_text[:1500])
    if m_id:
        ctx.bounty_id = m_id.group(1).upper()

    m_h1 = re.search(r"(?m)^#\s+(?:\[BP-\d+\]\s*)?(.+)$", md_text)
    if m_h1:
        ctx.program_name = m_h1.group(1).strip()

    m_plat = re.search(r"(?im)^\s*[-*]?\s*\*\*Platform:\*\*\s*`?([^`\n]+)`?", md_text)
    if m_plat:
        ctx.platform = m_plat.group(1).strip()
    m_url = re.search(r"(?im)^\s*[-*]?\s*\*\*(?:Program URL|Source URL):\*\*\s*<?(https?://[^\s>]+)>?", md_text)
    if m_url:
        ctx.source_url = m_url.group(1).strip()
    m_rew = re.search(r"(?im)^\s*[-*]?\s*\*\*Reward(?: Summary| Range)?:\*\*\s*`?([^`\n]+)`?", md_text)
    if m_rew:
        ctx.reward_summary = m_rew.group(1).strip()

    parts = re.split(r"(?m)^(#{2,3}\s+.+)$", md_text)
    sections: list[tuple[str, str]] = []
    for i in range(1, len(parts) - 1, 2):
        sections.append((parts[i].strip().lower(), parts[i + 1]))

    for heading, body in sections:
        if any(k in heading for k in ("out of scope", "out-of-scope", "excluded asset")):
            for item in _extract_bullets(body):
                token = item.split("—")[0].strip().strip("`")
                if token and token not in ctx.out_of_scope_targets:
                    ctx.out_of_scope_targets.append(token)
        elif any(k in heading for k in ("in scope", "in-scope", "target", "asset")):
            for item in _extract_bullets(body):
                token = item.split("—")[0].strip().strip("`")
                if token and token not in ctx.in_scope_targets:
                    ctx.in_scope_targets.append(token)
        elif any(k in heading for k in ("non-qualifying", "non qualifying", "ineligible", "excluded vuln")):
            for item in _extract_bullets(body):
                if item not in ctx.non_qualifying:
                    ctx.non_qualifying.append(item)
        elif any(k in heading for k in ("must not", "prohibited", "do not", "disqualif", "rules of engagement", "legal", "guardrail")):
            existing_norm = {re.sub(r"^\*\*prohibited:\*\*\s*", "", x, flags=re.IGNORECASE).strip().lower() for x in ctx.must_not_do}
            for item in _extract_bullets(body):
                cleaned = re.sub(r"^\*\*prohibited:\*\*\s*", "", item, flags=re.IGNORECASE).strip()
                if cleaned and cleaned.lower() not in existing_norm:
                    ctx.must_not_do.append(cleaned)
                    existing_norm.add(cleaned.lower())
        elif any(k in heading for k in ("reward", "qualif", "payout", "bounty", "financial", "success")):
            for item in _extract_bullets(body):
                if item not in ctx.qualifying_findings:
                    ctx.qualifying_findings.append(item)
            for ln in body.splitlines():
                s = ln.strip()
                if s.startswith("|") and s.endswith("|") and "---" not in s:
                    cols = [c.strip().strip("`") for c in s.strip("|").split("|")]
                    if len(cols) >= 2 and cols[0].lower() not in ("severity", "tier", "category"):
                        ctx.reward_table.append(
                            {
                                "severity": cols[0],
                                "reward": cols[1],
                                "examples": cols[2] if len(cols) > 2 else "",
                            }
                        )
        elif "test account" in heading or "account" in heading:
            for ln in body.splitlines():
                s = ln.strip()
                if s.startswith("|") and s.endswith("|") and "---" not in s:
                    cols = [c.strip().strip("`") for c in s.strip("|").split("|")]
                    if len(cols) >= 2 and cols[0].lower() not in ("#", "id", "role", "username"):
                        ctx.test_accounts.append(
                            {
                                "role": cols[0],
                                "username": cols[1] if len(cols) > 1 else "",
                                "target_asset": cols[2] if len(cols) > 2 else "",
                            }
                        )

    m_ua = re.search(r"(?i)user[- ]agent\s*[:=]\s*`?([^\n`]{4,120})`?", md_text)
    if m_ua:
        ctx.required_user_agent = m_ua.group(1).strip()
    m_rps = re.search(r"(?i)(\d+(?:\.\d+)?)\s*(?:req(?:uests)?\s*/\s*s(?:ec)?|rps)", md_text)
    if m_rps:
        try:
            ctx.max_rps_hint = float(m_rps.group(1))
        except ValueError:
            pass

    return ctx


def build_bounty_context(
    *,
    bounty_meta: dict[str, Any] | None = None,
    operator_attachments: list[dict[str, Any]] | None = None,
    additional_context: str = "",
) -> BountyBriefContext:
    """Consolidate bounty program metadata from the vault and any attached .md files."""
    ctx = BountyBriefContext()

    if isinstance(bounty_meta, dict) and bounty_meta:
        ctx.bounty_id = str(bounty_meta.get("bounty_id") or "").upper()
        ctx.program_name = str(bounty_meta.get("program_name") or "")
        ctx.platform = str(bounty_meta.get("platform") or "")
        ctx.source_url = str(bounty_meta.get("source_url") or "")
        ctx.reward_summary = str(bounty_meta.get("reward_summary") or "")
        ctx.raw_sources.append(f"vault:{ctx.bounty_id or bounty_meta.get('slug', 'bounty')}")
        for item in bounty_meta.get("in_scope_targets") or []:
            asset = str(item.get("asset") if isinstance(item, dict) else item).strip()
            if asset and asset not in ctx.in_scope_targets:
                ctx.in_scope_targets.append(asset)
        for item in bounty_meta.get("out_of_scope_targets") or []:
            asset = str(item.get("asset") if isinstance(item, dict) else item).strip()
            if asset and asset not in ctx.out_of_scope_targets:
                ctx.out_of_scope_targets.append(asset)
        for q in bounty_meta.get("qualifying_findings") or []:
            if isinstance(q, dict):
                sev = str(q.get("severity_or_category") or q.get("severity") or q.get("title") or "").strip()
                rew = str(q.get("reward_amount") or q.get("reward") or "").strip()
                # Reward-grid entries carry the vulnerability CATEGORIES (RCE/SQLi/XSS/IDOR/...)
                # under ``qualifying_vulns``; without them the reward-alignment matcher would
                # only ever see the severity+reward label ("Critical — 2500 EUR") and never map
                # the paid-for bug classes to their probe layers.
                ex = str(
                    q.get("examples")
                    or q.get("qualifying_vulns")
                    or q.get("qualifying_findings")
                    or q.get("vuln_types")
                    or q.get("description")
                    or ""
                ).strip()
                parts = [p for p in (sev, rew, ex) if p]
                s = " — ".join(parts) if parts else ""
            else:
                s = str(q).strip()
            if s and s not in ctx.qualifying_findings:
                ctx.qualifying_findings.append(s)
        for nq in bounty_meta.get("non_qualifying") or []:
            s = str(nq).strip()
            if s and s not in ctx.non_qualifying:
                ctx.non_qualifying.append(s)
        for mnd in bounty_meta.get("must_not_do") or []:
            s = str(mnd).strip()
            if s and s not in ctx.must_not_do:
                ctx.must_not_do.append(s)
        for row in bounty_meta.get("reward_table") or []:
            if isinstance(row, dict):
                ctx.reward_table.append(
                    {
                        "severity": str(row.get("severity") or ""),
                        "reward": str(row.get("reward") or ""),
                        "examples": str(row.get("examples") or ""),
                    }
                )
        for acc in bounty_meta.get("test_accounts") or []:
            if isinstance(acc, dict):
                ctx.test_accounts.append(dict(acc))

    for att in operator_attachments or []:
        fname = str(att.get("filename") or "attached.md")
        content = str(att.get("content") or "")
        if not content.strip():
            continue
        parsed = parse_bounty_markdown(content, filename=fname)
        if not ctx.bounty_id and parsed.bounty_id:
            ctx.bounty_id = parsed.bounty_id
        if not ctx.program_name and parsed.program_name:
            ctx.program_name = parsed.program_name
        if not ctx.platform and parsed.platform:
            ctx.platform = parsed.platform
        if not ctx.source_url and parsed.source_url:
            ctx.source_url = parsed.source_url
        if not ctx.reward_summary and parsed.reward_summary:
            ctx.reward_summary = parsed.reward_summary
        if not ctx.required_user_agent and parsed.required_user_agent:
            ctx.required_user_agent = parsed.required_user_agent
        if ctx.max_rps_hint is None and parsed.max_rps_hint is not None:
            ctx.max_rps_hint = parsed.max_rps_hint
        for src in parsed.raw_sources:
            if src not in ctx.raw_sources:
                ctx.raw_sources.append(src)
        for item in parsed.in_scope_targets:
            if item not in ctx.in_scope_targets:
                ctx.in_scope_targets.append(item)
        for item in parsed.out_of_scope_targets:
            if item not in ctx.out_of_scope_targets:
                ctx.out_of_scope_targets.append(item)
        for item in parsed.qualifying_findings:
            if item not in ctx.qualifying_findings:
                ctx.qualifying_findings.append(item)
        for item in parsed.non_qualifying:
            if item not in ctx.non_qualifying:
                ctx.non_qualifying.append(item)
        for item in parsed.must_not_do:
            if item not in ctx.must_not_do:
                ctx.must_not_do.append(item)
        if not ctx.reward_table and parsed.reward_table:
            ctx.reward_table.extend(parsed.reward_table)
        if not ctx.test_accounts and parsed.test_accounts:
            ctx.test_accounts.extend(parsed.test_accounts)

    if additional_context.strip():
        parsed_extra = parse_bounty_markdown(additional_context, filename="operator_notes")
        for item in parsed_extra.must_not_do:
            if item not in ctx.must_not_do:
                ctx.must_not_do.append(item)

    return ctx


def score_assessment_plan(
    *,
    layers: list[dict[str, Any]],
    bounty_ctx: BountyBriefContext,
    initial_profile: dict[str, Any],
    available_tools: set[str],
    excluded_layers: set[str],
) -> tuple[float, dict[str, float]]:
    """Deterministic Karpathy-style objective metric (0.0 .. 100.0) for a candidate plan.

    Every planning mutation is evaluated against this fixed, reproducible rubric so the
    Keep/Discard ratchet guarantees monotonic plan quality improvement.
    """
    breakdown: dict[str, float] = {}

    # 1. Policy Compliance (25 pts): hard penalty if any prohibited layer is present
    violating = [e["layer"] for e in layers if e.get("layer") in excluded_layers]
    breakdown["policy_compliance"] = 0.0 if violating else 25.0

    # 2. Qualifying Reward Alignment (25 pts)
    if bounty_ctx.qualifying_findings or bounty_ctx.reward_table:
        aligned = sum(1 for e in layers if e.get("qualifying_alignment"))
        top_aligned = sum(1 for e in layers[:3] if e.get("qualifying_alignment"))
        breakdown["reward_alignment"] = round(min(25.0, aligned * 5.0 + top_aligned * 3.5), 2)
    else:
        breakdown["reward_alignment"] = 20.0 if layers else 0.0

    # 3. Host Tool Availability & Realism (20 pts)
    all_tools = [t for e in layers for t in (e.get("tools") or [])]
    if not all_tools:
        breakdown["tool_realism"] = 0.0
    elif not available_tools:
        breakdown["tool_realism"] = 18.0
    else:
        present = sum(1 for t in all_tools if t in available_tools)
        breakdown["tool_realism"] = round(20.0 * (present / len(all_tools)), 2)

    # 4. Test Account, Tech Stack & WAF Leverage (15 pts)
    leverage = 5.0
    if bounty_ctx.test_accounts:
        auth_entry = next((e for e in layers if e.get("layer") == "auth_fuzz"), None)
        if auth_entry and float(auth_entry.get("priority", 0)) >= 95.0:
            leverage += 5.0
    else:
        leverage += 4.0
    waf = str(initial_profile.get("waf") or "").strip()
    if waf:
        # Reward keeping low-noise logic layers ahead of noisy fuzzers when WAF is detected
        top_names = [e.get("layer") for e in layers[:3]]
        if any(x in top_names for x in ("auth_fuzz", "surface_exposure", "side_door")):
            leverage += 5.0
    else:
        leverage += 4.0
    breakdown["surface_leverage"] = round(min(15.0, leverage), 2)

    # 5. Secondary Harness Staging (10 pts): heavy harnesses staged after fast probes
    deep = next((e for e in layers if e.get("layer") == "deep_exploit"), None)
    if deep is None:
        breakdown["harness_staging"] = 8.0
    elif float(deep.get("priority", 0)) < 90.0:
        breakdown["harness_staging"] = 10.0
    else:
        breakdown["harness_staging"] = 4.0

    # 6. Breadth & Rationale Completeness (5 pts)
    non_empty_rat = sum(1 for e in layers if str(e.get("rationale") or "").strip())
    breakdown["breadth_clarity"] = round(min(5.0, (len(layers) >= 4) * 2.5 + (non_empty_rat / max(1, len(layers))) * 2.5), 2)

    total = round(sum(breakdown.values()), 2)
    return total, breakdown


@dataclass
class PlanIterationRecord:
    round_num: int
    stage: str  # baseline | ratchet_mutation | finalization
    source: str  # llm | deterministic
    quality_score: int
    score_delta: float = 0.0
    ratchet_decision: str = "KEEP"  # KEEP | DISCARD
    metric_breakdown: dict[str, float] = field(default_factory=dict)
    critique_points: list[str] = field(default_factory=list)
    improvements_applied: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=_utc_now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "round_num": self.round_num,
            "stage": self.stage,
            "source": self.source,
            "quality_score": self.quality_score,
            "score_delta": self.score_delta,
            "ratchet_decision": self.ratchet_decision,
            "metric_breakdown": dict(self.metric_breakdown),
            "critique_points": list(self.critique_points),
            "improvements_applied": list(self.improvements_applied),
            "timestamp": self.timestamp,
        }


@dataclass
class AssessmentPlan:
    target: str
    target_kind: str
    bounty_id: str = ""
    profile_id: str = ""
    program_name: str = ""
    created_at: str = field(default_factory=_utc_now)
    rounds_completed: int = 0
    best_score: float = 0.0
    plan_ledger_path: str = ""
    knowns_summary: dict[str, Any] = field(default_factory=dict)
    prioritized_layers: list[dict[str, Any]] = field(default_factory=list)
    selected_tools: list[str] = field(default_factory=list)
    selected_harnesses: list[str] = field(default_factory=list)
    excluded_layers: list[dict[str, str]] = field(default_factory=list)
    guardrails: list[str] = field(default_factory=list)
    out_of_scope_hosts: list[str] = field(default_factory=list)
    refinement_log: list[PlanIterationRecord] = field(default_factory=list)

    @property
    def layer_priority_overrides(self) -> dict[str, float]:
        # Reward-aligned layers get a bounded lift so the bug classes the program actually
        # pays for outrank generic infrastructure layers (port scans / raw TLS on a
        # CDN-fronted web app) within a bounded budget. Without this the plan's coverage
        # rank lets infra consume the whole iteration budget before SQLi/XSS/IDOR/race run.
        out: dict[str, float] = {}
        for item in self.prioritized_layers:
            layer = item.get("layer")
            if not layer:
                continue
            base = float(item.get("priority", 80.0))
            alignment = item.get("qualifying_alignment") or []
            lift = 0.0
            if alignment:
                lift = 18.0 + 4.0 * max(0, len(alignment) - 1)
            out[str(layer)] = base + lift
        if str(self.target_kind).lower() == "url":
            # L3/L4 port + share enumeration is near-worthless on a web target (almost always
            # CDN-fronted) and was observed consuming the bounded budget ahead of the reward-
            # qualifying web layers; push pure infra to the very back of the selection queue.
            for infra_layer in ("network", "lan_shares"):
                if infra_layer not in out:
                    out[infra_layer] = 60.0
        return out

    @property
    def excluded_layer_reasons(self) -> dict[str, str]:
        return {
            str(item["layer"]): str(item.get("reason") or "Excluded by bounty program policy")
            for item in self.excluded_layers
            if item.get("layer")
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "target_kind": self.target_kind,
            "bounty_id": self.bounty_id,
            "profile_id": self.profile_id,
            "program_name": self.program_name,
            "created_at": self.created_at,
            "rounds_completed": self.rounds_completed,
            "best_score": self.best_score,
            "plan_ledger_path": self.plan_ledger_path,
            "knowns_summary": self.knowns_summary,
            "prioritized_layers": self.prioritized_layers,
            "selected_tools": self.selected_tools,
            "selected_harnesses": self.selected_harnesses,
            "excluded_layers": self.excluded_layers,
            "guardrails": self.guardrails,
            "out_of_scope_hosts": self.out_of_scope_hosts,
            "refinement_log": [r.to_dict() for r in self.refinement_log],
        }

    def to_markdown(self) -> str:
        lines = [
            f"# Reward-Optimized Assessment Plan — {self.target}",
            "",
            f"- **Target:** `{self.target}` (`{self.target_kind}`)",
            f"- **Bounty Program:** `{self.bounty_id or 'Standalone'}` {('(' + self.program_name + ')') if self.program_name else ''}".strip(),
            f"- **Profile ID:** `{self.profile_id or 'pending'}`",
            f"- **Karpathy Planning Ratchet:** `{self.rounds_completed}` round(s), Final Score: `{self.best_score:.1f}/100`",
            f"- **Generated:** `{self.created_at}`",
            "",
            "## 1. Prioritized Attack Surface & Tooling Plan",
            "",
            "| Priority | Layer | Selected Tools | Secondary Harnesses | Reward Alignment / Rationale |",
            "|---:|---|---|---|---|",
        ]
        for item in self.prioritized_layers:
            tools_s = ", ".join(f"`{t}`" for t in (item.get("tools") or [])) or "_auto_"
            harn_s = ", ".join(f"`{h}`" for h in (item.get("harnesses") or [])) or "—"
            rat = str(item.get("rationale") or "").replace("|", "/")
            lines.append(
                f"| {int(round(float(item.get('priority', 80))))} | `{item['layer']}` | {tools_s} | {harn_s} | {rat} |"
            )

        lines.extend(["", "## 2. Selected Tools & Secondary Harnesses", ""])
        lines.append(f"- **Primary Tools ({len(self.selected_tools)}):** " + (", ".join(f"`{t}`" for t in self.selected_tools) or "_none_"))
        lines.append(f"- **Secondary Harnesses ({len(self.selected_harnesses)}):** " + (", ".join(f"`{h}`" for h in self.selected_harnesses) or "_none installed/selected_"))

        if self.excluded_layers or self.guardrails:
            lines.extend(["", "## 3. Bounty Guardrails & Excluded Vectors", ""])
            for ex in self.excluded_layers:
                lines.append(f"- **EXCLUDED LAYER `{ex['layer']}`:** {ex['reason']}")
            for g in self.guardrails[:12]:
                lines.append(f"- **MUST NOT DO:** {g}")

        lines.extend(["", "## 4. Karpathy Keep/Discard Planning Ratchet Log", ""])
        for rec in self.refinement_log:
            delta_s = f"{rec.score_delta:+.1f}"
            lines.append(
                f"### Round {rec.round_num} — {rec.stage} [{rec.ratchet_decision}] "
                f"({rec.source}, score {rec.quality_score}/100, Δ {delta_s})"
            )
            if rec.critique_points:
                lines.append("- **Critique / Gaps Identified:**")
                for c in rec.critique_points:
                    lines.append(f"  - {c}")
            if rec.improvements_applied:
                lines.append("- **Improvements Applied:**")
                for imp in rec.improvements_applied:
                    lines.append(f"  - {imp}")
            lines.append("")

        return "\n".join(lines).strip() + "\n"

    def to_prompt_summary(self) -> str:
        lines = [
            f"## Finalized Reward-Optimized Assessment Plan (Karpathy Ratchet: {self.rounds_completed} rounds, score {self.best_score:.1f}/100)",
        ]
        if self.bounty_id or self.program_name:
            lines.append(f"Bounty Program: {self.bounty_id} {self.program_name}".strip())
        if self.prioritized_layers:
            top = ", ".join(
                f"{x['layer']}(p={int(round(float(x.get('priority', 80))))})"
                for x in self.prioritized_layers[:8]
            )
            lines.append(f"Priority Order: {top}")
        if self.selected_tools:
            lines.append("Selected Tools: " + ", ".join(self.selected_tools[:14]))
        if self.selected_harnesses:
            lines.append("Secondary Harnesses: " + ", ".join(self.selected_harnesses))
        if self.excluded_layers:
            lines.append(
                "STRICTLY EXCLUDED LAYERS: "
                + "; ".join(f"{e['layer']} ({e['reason']})" for e in self.excluded_layers)
            )
        if self.guardrails:
            lines.append("STRICT GUARDRAILS: " + " | ".join(self.guardrails[:6]))
        return "\n".join(lines)


class BountyPlanRefiner:
    """Karpathy Keep/Discard ratchet loop for iterative pre-execution planning & tool selection."""

    def __init__(
        self,
        router: LlamaSwapRouter | None = None,
        *,
        brain: MarkdownBrain | None = None,
    ) -> None:
        self.router = router
        self.brain = brain or MarkdownBrain()

    def _compute_exclusions(self, bounty_ctx: BountyBriefContext) -> list[dict[str, str]]:
        combined_rules = " \n ".join(bounty_ctx.must_not_do + bounty_ctx.non_qualifying).lower()
        excluded: dict[str, str] = {}
        if not combined_rules.strip():
            return []
        for keywords, layers, reason in PROHIBITED_TO_EXCLUDED_LAYERS:
            if any(kw in combined_rules for kw in keywords):
                for layer in layers:
                    excluded.setdefault(layer, reason)
        return [{"layer": k, "reason": v} for k, v in excluded.items()]

    def _build_draft_layers(
        self,
        *,
        target_kind: str,
        initial_profile: dict[str, Any],
        bounty_ctx: BountyBriefContext,
        existing_profile: dict[str, Any] | None,
        available_tools: set[str],
        excluded_layers: set[str],
    ) -> list[dict[str, Any]]:
        layers_by_name: dict[str, dict[str, Any]] = {}

        def _add_or_boost(
            layer: str,
            priority: float,
            tools: list[str],
            harnesses: list[str],
            reason: str,
            qualifying_hits: list[str] | None = None,
        ) -> None:
            if layer in excluded_layers:
                return
            usable_tools = [t for t in tools if not available_tools or t in available_tools]
            usable_harnesses = [h for h in harnesses if h in available_tools]
            if layer in layers_by_name:
                entry = layers_by_name[layer]
                entry["priority"] = max(float(entry["priority"]), priority)
                for t in usable_tools:
                    if t not in entry["tools"]:
                        entry["tools"].append(t)
                for h in usable_harnesses:
                    if h not in entry["harnesses"]:
                        entry["harnesses"].append(h)
                for q in (qualifying_hits or []):
                    if q not in entry["qualifying_alignment"]:
                        entry["qualifying_alignment"].append(q)
                if reason and reason not in entry["rationale"]:
                    entry["rationale"] = f"{entry['rationale']}; {reason}"
            else:
                layers_by_name[layer] = {
                    "layer": layer,
                    "priority": priority,
                    "tools": usable_tools or list(tools[:2]),
                    "harnesses": usable_harnesses,
                    "qualifying_alignment": list(qualifying_hits or []),
                    "rationale": reason,
                }

        if target_kind == "url":
            _add_or_boost("web_recon", 86.0, ["http_probe", "httpx", "ffuf", "arjun"], [], "Baseline web/API surface mapping")
            _add_or_boost("surface_exposure", 89.0, ["surface_exposure", "httpx"], ["strix"], "Shadow subdomains, exposed BaaS/GraphQL/API keys")
            _add_or_boost("side_door", 87.0, ["side_door", "ffuf"], ["strix"], "Auxiliary portals, open registration, admin panels")
            _add_or_boost("auth_fuzz", 92.0, ["auth_fuzz", "http_probe"], ["strix", "shannon"], "Authenticated logic abuse, BOLA/IDOR, mass assignment")
            _add_or_boost("web_api", 90.0, ["ffuf", "arjun", "http_probe", "httpx"], ["strix"], "API surface: mass assignment, BOLA/IDOR, object-level authz, endpoint enumeration")
            _add_or_boost("web_probe", 89.0, ["http_probe", "httpx"], ["strix"], "Auth/session/cookie posture and direct-object probing on live endpoints")
            _add_or_boost("race", 88.0, ["race_engine", "http_probe"], ["strix"], "TOCTOU / business-logic race conditions (concurrent request / single-packet HTTP/2)")
            _add_or_boost("web_cve", 88.0, ["nuclei", "httpx"], ["strix"], "Known CVEs and template-backed misconfigurations")
            _add_or_boost("web_sqli", 84.0, ["sqlmap", "http_probe"], ["strix"], "Injection testing on discovered parameters")
            _add_or_boost("web_xss", 82.0, ["dalfox", "http_probe"], ["shannon"], "Reflected/DOM XSS parameter analysis")
            _add_or_boost("tls", 72.0, ["testssl", "http_probe"], [], "TLS protocol and certificate posture")
        else:
            _add_or_boost("network", 92.0, ["nmap", "device_identity"], [], "Port/service enumeration on target host")
            _add_or_boost("lan_shares", 86.0, ["netexec", "smbmap"], [], "SMB/SSH/WinRM remote admin and share posture")
            _add_or_boost("web_cve", 85.0, ["nuclei", "httpx"], ["strix"], "Web/management interface CVE checks")
            _add_or_boost("tls", 74.0, ["testssl"], [], "TLS service hygiene")

        qualifying_blob = "\n".join(
            bounty_ctx.qualifying_findings
            + [f"{r.get('severity', '')} {r.get('reward', '')} {r.get('examples', '')}" for r in bounty_ctx.reward_table]
        ).lower()

        if qualifying_blob.strip():
            for keywords, layer, tools, harnesses, boost_prio in QUALIFYING_TO_LAYERS:
                hits = [kw for kw in keywords if kw in qualifying_blob]
                if hits:
                    _add_or_boost(
                        layer,
                        boost_prio,
                        tools,
                        harnesses,
                        f"Directly targets bounty qualifying category ({', '.join(hits[:3])})",
                        qualifying_hits=hits[:4],
                    )

        if bounty_ctx.test_accounts:
            _add_or_boost(
                "auth_fuzz",
                99.0,
                ["auth_fuzz", "http_probe", "arjun"],
                ["strix", "shannon"],
                f"Operator supplied {len(bounty_ctx.test_accounts)} test account(s) — high-ROI BOLA/IDOR/privilege-escalation focus",
                qualifying_hits=["authenticated-access-control", "bola/idor"],
            )

        tech_blob = " ".join(str(t) for t in (initial_profile.get("tech_stack") or [])).lower()
        if any(k in tech_blob for k in ("graphql", "apollo", "hasura", "firebase", "supabase")):
            _add_or_boost("surface_exposure", 96.0, ["surface_exposure", "http_probe", "nuclei"], ["strix"], "Phase-0 detected GraphQL/BaaS stack")
        if any(k in tech_blob for k in ("wordpress", "drupal", "joomla", "jenkins", "gitlab", "spring", "struts", "tomcat", "nginx", "php")):
            _add_or_boost("web_cve", 95.0, ["nuclei", "httpx"], ["strix"], "Phase-0 detected high-value CMS/framework stack for targeted CVE templates")

        if "strix" in available_tools or "shannon" in available_tools:
            _add_or_boost(
                "deep_exploit",
                83.0,
                ["strix" if "strix" in available_tools else "shannon"],
                [h for h in ("strix", "shannon") if h in available_tools],
                "Staged secondary harness deep-dive on leads discovered by fast built-in probes",
            )

        if existing_profile and existing_profile.get("verified_findings"):
            _add_or_boost(
                "auth_fuzz" if target_kind == "url" else "network",
                95.0,
                ["auth_fuzz", "http_probe"] if target_kind == "url" else ["nmap"],
                ["strix"] if "strix" in available_tools else [],
                "Build on prior vault profile findings for regression & deeper chaining",
            )

        ordered = sorted(layers_by_name.values(), key=lambda x: float(x["priority"]), reverse=True)
        return ordered

    def _propose_deterministic_mutation(
        self,
        *,
        round_num: int,
        layers: list[dict[str, Any]],
        bounty_ctx: BountyBriefContext,
        initial_profile: dict[str, Any],
        available_tools: set[str],
        excluded_layers: set[str],
    ) -> tuple[list[dict[str, Any]], list[str], list[str]]:
        cand = copy.deepcopy(layers)
        critique: list[str] = []
        improvements: list[str] = []

        # Mutation 1: Tool availability verification & substitution
        for entry in cand:
            missing = [t for t in entry.get("tools") or [] if available_tools and t not in available_tools]
            if missing:
                critique.append(f"Layer '{entry['layer']}' referenced unavailable tool(s): {', '.join(missing)}.")
                entry["tools"] = [t for t in entry["tools"] if not available_tools or t in available_tools]
                if not entry["tools"] and "http_probe" in available_tools:
                    entry["tools"].append("http_probe")
                improvements.append(f"Substituted installed host tools for layer '{entry['layer']}'.")

        # Mutation 2: Strict exclusion compliance
        before_cnt = len(cand)
        cand = [e for e in cand if e["layer"] not in excluded_layers]
        if len(cand) < before_cnt:
            critique.append("Candidate contained layer(s) conflicting with bounty Must-Not-Do rules.")
            improvements.append("Removed prohibited layer(s) to prevent bounty program disqualification.")

        # Mutation 3: Fast probes before heavy secondary harnesses
        heavy = next((e for e in cand if e["layer"] == "deep_exploit"), None)
        if heavy is not None and float(heavy["priority"]) >= 90.0:
            critique.append("Heavy secondary harness (`deep_exploit`) was scheduled ahead of fast recon/probe layers.")
            heavy["priority"] = 83.0
            improvements.append("Staged `deep_exploit` after fast recon/auth/CVE layers so sub-harnesses receive concrete leads.")

        # Mutation 4: WAF-aware ordering
        waf = str(initial_profile.get("waf") or initial_profile.get("waf_vendor") or "").strip()
        if waf and round_num == 2:
            critique.append(f"Target is protected by WAF ({waf}); noisy brute-force scans risk blocking or rate-limit penalties.")
            improvements.append(f"Prioritized low-noise logic/auth probes (`auth_fuzz`, `surface_exposure`, `side_door`) ahead of high-volume fuzzers due to {waf}.")
            for entry in cand:
                if entry["layer"] in ("auth_fuzz", "surface_exposure", "side_door"):
                    entry["priority"] = min(99.0, float(entry["priority"]) + 2.0)

        # Mutation 5: Reward-alignment & rationale sharpening on later rounds
        if round_num >= 2 and bounty_ctx.qualifying_findings:
            unaligned_top = [e for e in cand[:3] if not e.get("qualifying_alignment")]
            if unaligned_top:
                critique.append(f"Top layer '{unaligned_top[0]['layer']}' lacked explicit bounty qualifying-criteria tag.")
                unaligned_top[0]["qualifying_alignment"] = [bounty_ctx.qualifying_findings[0][:80]]
                improvements.append(f"Mapped top layer '{unaligned_top[0]['layer']}' to published bounty qualifying criteria.")

        if not critique:
            critique.append("Audited tool availability, policy exclusions, WAF posture, and reward-tier ordering.")
            improvements.append("Confirmed no higher-scoring mutation required; keeping current best plan.")

        cand.sort(key=lambda x: float(x["priority"]), reverse=True)
        return cand, critique, improvements

    async def _propose_llm_mutation(
        self,
        *,
        round_num: int,
        layers: list[dict[str, Any]],
        bounty_ctx: BountyBriefContext,
        initial_profile: dict[str, Any],
        available_tools: set[str],
        excluded_layers: set[str],
        prior_discards: list[str],
        tool_catalog_text: str = "",
        workflow: str = "",
    ) -> tuple[list[dict[str, Any]], list[str], list[str]] | None:
        if self.router is None:
            return None
        try:
            cand = copy.deepcopy(layers)
            strategy_md = self.brain.compose_strategy_prompt(
                workflow=workflow,
                playbooks=("bounty-strategy", "tool-selection", "finding-chaining"),
                max_chars=4500,
            )
            prompt = (
                f"{strategy_md}\n\n"
                f"{tool_catalog_text or ('Installed Tools: ' + json.dumps(sorted(available_tools)[:40]))}\n\n"
                "--- PLANNING RATCHET STATE ---\n"
                f"Planning Round: {round_num}\n"
                f"Bounty Program: {bounty_ctx.bounty_id} {bounty_ctx.program_name} (Reward: {bounty_ctx.reward_summary})\n"
                f"Qualifying Findings (END GOAL): {json.dumps(bounty_ctx.qualifying_findings[:12])}\n"
                f"Reward Table: {json.dumps(bounty_ctx.reward_table[:6])}\n"
                f"Must-Not-Do Rules (STRICT): {json.dumps(bounty_ctx.must_not_do[:10])}\n"
                f"Test Accounts Available: {len(bounty_ctx.test_accounts)}\n"
                f"Phase-0 Target Profile: tech_stack={initial_profile.get('tech_stack')}, "
                f"open_ports={initial_profile.get('open_ports')}, waf={initial_profile.get('waf')}, "
                f"endpoints={initial_profile.get('endpoints', [])[:10]}\n"
                f"Excluded Layers (NEVER RE-ADD): {sorted(excluded_layers)}\n"
                f"Previously Discarded Plan Mutations (DO NOT REPEAT): {json.dumps(prior_discards[-5:])}\n"
                f"Current Best Plan: {json.dumps(cand[:10])}\n\n"
                "Reason over ALL accessible tools and secondary harnesses above to improve our chances of winning "
                "the financial bounty reward through smart tool selection and finding chaining. "
                "Return ONLY valid JSON with keys:\n"
                '{"critique_points": ["..."], "improvements_applied": ["..."], '
                '"priority_adjustments": {"<layer_name>": <float 60..99>}, '
                '"tool_selections": {"<layer_name>": ["<ready_tool>", ...]}, '
                '"harness_selections": {"<layer_name>": ["<ready_harness>", ...]}, '
                '"rationale_updates": {"<layer_name>": "<chaining & bounty ROI rationale>"}}'
            )
            resp = await self.router.chat(
                role="orchestrator",
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are an autonomous bug bounty strategist running a Karpathy Keep/Discard planning ratchet. "
                            "Your end goal is earning legitimate financial bounty rewards strictly within scope and policy. "
                            "Return compact valid JSON only. Never weaken program exclusions or pick unavailable tools."
                        ),
                    },
                    {"role": "user", "content": prompt},
                ],
                temperature=0.2,
                max_tokens=850,
            )
            raw = resp.content.strip()
            m = re.search(r"\{.*\}", raw, re.DOTALL)
            if not m:
                return None
            data = json.loads(m.group(0))
            if not isinstance(data, dict):
                return None
            critique = [str(x).strip()[:240] for x in (data.get("critique_points") or []) if str(x).strip()][:5]
            improvements = [str(x).strip()[:240] for x in (data.get("improvements_applied") or []) if str(x).strip()][:5]
            adjustments = data.get("priority_adjustments") or {}
            tool_sels = data.get("tool_selections") or {}
            harn_sels = data.get("harness_selections") or {}
            rat_updates = data.get("rationale_updates") or {}
            for entry in cand:
                lname = str(entry["layer"])
                if lname in excluded_layers:
                    continue
                if isinstance(adjustments, dict) and lname in adjustments:
                    try:
                        entry["priority"] = max(55.0, min(99.0, float(adjustments[lname])))
                    except (TypeError, ValueError):
                        pass
                if isinstance(tool_sels, dict) and isinstance(tool_sels.get(lname), list):
                    valid_tools = [
                        str(t).strip()
                        for t in tool_sels[lname]
                        if str(t).strip() and (not available_tools or str(t).strip() in available_tools)
                    ]
                    if valid_tools:
                        entry["tools"] = list(dict.fromkeys(valid_tools))[:6]
                if isinstance(harn_sels, dict) and isinstance(harn_sels.get(lname), list):
                    valid_h = [
                        str(h).strip()
                        for h in harn_sels[lname]
                        if str(h).strip() in SECONDARY_HARNESS_NAMES
                        and (not available_tools or str(h).strip() in available_tools)
                    ]
                    if valid_h:
                        entry["harnesses"] = list(dict.fromkeys(valid_h))[:4]
                if isinstance(rat_updates, dict) and str(rat_updates.get(lname) or "").strip():
                    entry["rationale"] = str(rat_updates[lname]).strip()[:260]
            cand.sort(key=lambda x: float(x["priority"]), reverse=True)
            return cand, critique, improvements
        except Exception:
            return None

    async def refine_plan(
        self,
        *,
        target: str,
        target_kind: str,
        initial_profile: dict[str, Any],
        bounty_ctx: BountyBriefContext,
        existing_profile: dict[str, Any] | None = None,
        available_tools: set[str] | None = None,
        tool_catalog_text: str = "",
        workflow: str = "",
        profile_id: str = "",
        mission_dir: Path | None = None,
        rounds: int = 3,
        on_round: Callable[[PlanIterationRecord], Awaitable[None] | None] | None = None,
    ) -> AssessmentPlan:
        """Run the Karpathy Keep/Discard ratchet loop over the pre-execution plan."""
        avail = set(available_tools or set())
        total_rounds = max(2, min(8, int(rounds or 3)))
        excluded_list = self._compute_exclusions(bounty_ctx)
        excluded_set = {e["layer"] for e in excluded_list}
        plan_ledger = ResultsLedger(mission_dir / PLAN_RESULTS_TSV_NAME) if mission_dir is not None else None

        # Round 1: Baseline plan (always KEEP to anchor the ratchet)
        t0 = time.monotonic()
        best_layers = self._build_draft_layers(
            target_kind=target_kind,
            initial_profile=initial_profile,
            bounty_ctx=bounty_ctx,
            existing_profile=existing_profile,
            available_tools=avail,
            excluded_layers=excluded_set,
        )
        best_score, best_breakdown = score_assessment_plan(
            layers=best_layers,
            bounty_ctx=bounty_ctx,
            initial_profile=initial_profile,
            available_tools=avail,
            excluded_layers=excluded_set,
        )
        refinement_log: list[PlanIterationRecord] = []
        prior_discards: list[str] = []

        r1 = PlanIterationRecord(
            round_num=1,
            stage="baseline",
            source="deterministic",
            quality_score=int(round(best_score)),
            score_delta=0.0,
            ratchet_decision="KEEP",
            metric_breakdown=best_breakdown,
            critique_points=[
                f"Synthesized baseline plan across {len(best_layers)} applicable layer(s) from Phase-0 profile and bounty rules."
            ],
            improvements_applied=[
                f"Applied {len(excluded_list)} policy exclusion(s) and aligned priorities with "
                f"{len(bounty_ctx.qualifying_findings)} qualifying criteria and {len(bounty_ctx.test_accounts)} test account(s)."
            ],
        )
        refinement_log.append(r1)
        if plan_ledger is not None:
            plan_ledger.append(
                iteration=1,
                wave=1,
                phase="PLAN_BASELINE",
                layer="planning",
                component=target,
                tool="bounty_plan_refiner",
                variation="baseline_draft",
                outcome="BASELINE",
                info_gain=best_score / 100.0,
                decision="KEEP",
                duration_s=time.monotonic() - t0,
                lesson=r1.improvements_applied[0],
            )
        if on_round is not None:
            res = on_round(r1)
            if res is not None:
                await res

        # Rounds 2..N: Karpathy Keep/Discard Ratchet Mutations
        for rnum in range(2, total_rounds + 1):
            t_round = time.monotonic()
            stage = "finalization" if rnum == total_rounds else "ratchet_mutation"
            llm_out = await self._propose_llm_mutation(
                round_num=rnum,
                layers=best_layers,
                bounty_ctx=bounty_ctx,
                initial_profile=initial_profile,
                available_tools=avail,
                excluded_layers=excluded_set,
                prior_discards=prior_discards,
                tool_catalog_text=tool_catalog_text,
                workflow=workflow,
            )
            base_for_det = llm_out[0] if llm_out is not None else best_layers
            cand_layers, det_crit, det_imp = self._propose_deterministic_mutation(
                round_num=rnum,
                layers=base_for_det,
                bounty_ctx=bounty_ctx,
                initial_profile=initial_profile,
                available_tools=avail,
                excluded_layers=excluded_set,
            )
            if llm_out is not None:
                _, llm_crit, llm_imp = llm_out
                critique = (llm_crit + [c for c in det_crit if c not in llm_crit])[:6]
                improvements = (llm_imp + [i for i in det_imp if i not in llm_imp])[:6]
                source = "llm"
            else:
                critique, improvements, source = det_crit, det_imp, "deterministic"

            cand_score, cand_breakdown = score_assessment_plan(
                layers=cand_layers,
                bounty_ctx=bounty_ctx,
                initial_profile=initial_profile,
                available_tools=avail,
                excluded_layers=excluded_set,
            )
            delta = round(cand_score - best_score, 2)

            # Karpathy Ratchet: KEEP only strictly better plans (or equal-score structural improvements on final round);
            # DISCARD any regression so plan quality is monotonically non-decreasing.
            if cand_score > best_score:
                decision = "KEEP"
                best_layers = cand_layers
                best_score = cand_score
                best_breakdown = cand_breakdown
            elif cand_score == best_score and cand_layers != best_layers:
                decision = "KEEP"
                best_layers = cand_layers
                best_breakdown = cand_breakdown
            else:
                decision = "DISCARD"
                discard_lesson = (
                    f"Round {rnum} mutation scored {cand_score:.1f} vs best {best_score:.1f} (Δ {delta:+.1f}); "
                    f"reverted to best plan."
                )
                prior_discards.append(discard_lesson)
                improvements = [discard_lesson]

            rec = PlanIterationRecord(
                round_num=rnum,
                stage=stage,
                source=source,
                quality_score=int(round(best_score)),
                score_delta=delta,
                ratchet_decision=decision,
                metric_breakdown=best_breakdown,
                critique_points=critique,
                improvements_applied=improvements,
            )
            refinement_log.append(rec)
            if plan_ledger is not None:
                plan_ledger.append(
                    iteration=rnum,
                    wave=1,
                    phase="PLAN_RATCHET",
                    layer="planning",
                    component=target,
                    tool="bounty_plan_refiner",
                    variation=f"{source}_{stage}",
                    outcome="IMPROVED" if delta > 0 else ("NO_CHANGE" if delta == 0 else "REGRESSION"),
                    info_gain=max(0.0, delta / 100.0),
                    decision=decision,
                    duration_s=time.monotonic() - t_round,
                    lesson=improvements[0] if improvements else "ratchet step",
                )
            if on_round is not None:
                res = on_round(rec)
                if res is not None:
                    await res

        selected_tools: list[str] = []
        selected_harnesses: list[str] = []
        for entry in best_layers:
            for t in entry.get("tools") or []:
                if t not in selected_tools and t not in SECONDARY_HARNESS_NAMES:
                    selected_tools.append(t)
            for h in entry.get("harnesses") or []:
                if h not in selected_harnesses:
                    selected_harnesses.append(h)

        return AssessmentPlan(
            target=target,
            target_kind=target_kind,
            bounty_id=bounty_ctx.bounty_id,
            profile_id=profile_id,
            program_name=bounty_ctx.program_name,
            rounds_completed=len(refinement_log),
            best_score=best_score,
            plan_ledger_path=str(plan_ledger.path) if plan_ledger is not None else "",
            knowns_summary={
                "has_bounty_rules": bounty_ctx.has_bounty_rules,
                "qualifying_criteria_count": len(bounty_ctx.qualifying_findings),
                "must_not_do_count": len(bounty_ctx.must_not_do),
                "test_accounts_count": len(bounty_ctx.test_accounts),
                "had_existing_profile": existing_profile is not None,
                "phase0_tech_stack": list(initial_profile.get("tech_stack") or [])[:12],
                "phase0_open_ports": list(initial_profile.get("open_ports") or [])[:12],
                "phase0_waf": str(initial_profile.get("waf") or initial_profile.get("waf_vendor") or ""),
            },
            prioritized_layers=best_layers,
            selected_tools=selected_tools,
            selected_harnesses=selected_harnesses,
            excluded_layers=excluded_list,
            guardrails=list(bounty_ctx.must_not_do[:12]),
            out_of_scope_hosts=list(bounty_ctx.out_of_scope_targets[:20]),
            refinement_log=refinement_log,
        )
