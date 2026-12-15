"""Dynamic Markdown Brain Loader & Live Tool/Sub-Harness Capability Catalog.

Implements the Karpathy-style separation between:
  - Thin deterministic Python kernel (ScopeGuard, ResourceGuard, ToolRunner,
    DeterministicVerifier, ResultsLedger, Vault sync), and
  - Living, human-editable Markdown brain (`program.md`, `playbooks/*.md`,
    `skills/*/SKILL.md`) loaded dynamically with mtime auto-reload so the AI
    agent always reasons over up-to-date strategy, bounty-reward priorities,
    finding-chaining guidance, and the live catalog of installed tools and
    secondary harnesses on this host.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from harness.adapters.registry import AdapterRegistry
from harness.core.capability_contract import (
    CapabilityContract,
    contract_for_tool,
    decision_rules_text,
    precondition_glossary_text,
    render_runtime_facts,
)
from harness.config import REPO_ROOT


BUILTIN_PROBES: frozenset[str] = frozenset(
    {
        "http_probe",
        "surface_intel",
        "surface_exposure",
        "side_door_probe",
        "side_door",
        "api_exhaustion",
        "auth_fuzz",
        "lan_discovery",
        "device_identity",
    }
)

SECONDARY_HARNESSES: frozenset[str] = frozenset(
    {
        "strix",
        "strixctl",
        "shannon",
        "shannonctl",
        "stride_gpt",
        "vulnhuntr",
        "whitebox_audit",
        "hexstrike_ai",
        "hexstrike_mcp",
        "hexstrikectl",
        "promptfoo",
        "garak",
    }
)

TOOL_CAPABILITY_DESCRIPTIONS: dict[str, str] = {
    "http_probe": "Built-in zero-dep HTTP/HTTPS probe and capture feeder: recon adds robots.txt + same-host JS-chunk mining; every other --mode value is accepted but sends one plain GET. Evidence only -- it emits no candidates, so certification belongs to auth_fuzz, autorize_engine, sqlmap, race_engine or surface_intel --mode baas_mining.",
    "surface_intel": "Built-in Tier-1 probe. Valid --mode values: ct_logs, origin_exposure, subdomain_sweep, baas_mining.",
    "surface_exposure": "Built-in Tier-1 surface exposure probe. Valid --mode values: ct_logs, origin_exposure, subdomain_sweep, baas_mining.",
    "side_door_probe": "Built-in Tier-1 auxiliary portal discovery (auto --mode side_door: helpdesk, wiki, admin panels, open registration).",
    "side_door": "Built-in Tier-1 side-door portal & open registration sweep (auto --mode side_door).",
    "api_exhaustion": "Built-in Tier-1 unbounded API / quota / token consumption probe (auto --mode exhaustion; skip if DoS prohibited).",
    "auth_fuzz": "Built-in Tier-2 BOLA/IDOR & authenticated logic abuse probe. Valid --mode values: bootstrap, bola, mass_assign, logic_abuse (use logic_abuse for tier/subscription escalation).",
    "lan_discovery": "Built-in local network / ARP / neighbor discovery for authorized LAN assessments.",
    "device_identity": "Built-in passive host fingerprinting (MAC OUI, reverse DNS, service banners).",
    "httpx": "Fast HTTP probing for live hosts, status codes, titles, technologies, and TLS metadata.",
    "nuclei": "Template-based CVE, misconfiguration, exposed panel, and stack-specific vulnerability verification (use -jsonl, never -json).",
    "ffuf": "Fast web directory, endpoint, vhost, and parameter discovery fuzzer.",
    "arjun": "Hidden HTTP query, JSON, and body parameter discovery on API/web endpoints.",
    "jwt_tool": "First-class JWT auditor: decodes tokens (or loads from --session-file), audits alg:none / kid / jku / x5u / weak HMAC secrets, and emits structured findings + modified test tokens (evidence only today: no verifier branch accepts jwt_* types yet).",
    "schemathesis": "Authenticated OpenAPI/Swagger/GraphQL property-based fuzzer with Session Vault auth header/cookie injection (--session-file) and strict --rate-limit RPS caps.",
    "dalfox": "Parameter analysis and reflected/DOM XSS verification.",
    "sqlmap": "Automated SQL injection detection and read-only database verification on discovered parameters.",
    "wafw00f": "Web Application Firewall (WAF) detection and fingerprinting.",
    "testssl": "Deep TLS/SSL protocol, cipher suite, and certificate vulnerability audit.",
    "nmap": "TCP/UDP port scanning, service/version fingerprinting, and NSE script checks.",
    "netexec": "SMB/WinRM/SSH/LDAP/MSSQL network service enumeration and access posture checks.",
    "smbmap": "SMB share listing and read/write permission auditing.",
    "trivy": "Filesystem, container image, IaC, and dependency vulnerability/SBOM scanning.",
    "semgrep": "Static application security testing (SAST) over authorized local codebases.",
    "gitleaks": "Secret and credential leak detection in repositories and local files.",
    "binwalk": "Firmware image inspection and embedded filesystem analysis.",
    "lynis": "Local Linux host security hardening and configuration audit.",
    "osquery": "Local host/endpoint posture inspection (extensions, packages, listeners, sessions).",
    "wifite2": "Authorized WiFi WPA2/WPA3/WPS security assessment.",
    "strix": "Secondary AI sub-harness (detached Docker via strixctl): deep multi-step web/API verification on concrete leads.",
    "strixctl": "Detached Strix controller (start -> status -> collect -> stop) for deep lead follow-up.",
    "shannon": "Secondary white-box AI sub-harness (detached Docker/Temporal via shannonctl): analyzes local source/sourcemaps + proves live exploits (Injection/XSS/Auth/AuthZ/SSRF) and emits partial sink leads for interpretation.",
    "shannonctl": "Detached Shannon controller (start --repo-path <dir> -> status -> collect -> stop) for white-box source-to-live-verification.",
    "stride_gpt": "Secondary STRIDE threat-modeling assistant for architectural risk analysis.",
    "vulnhuntr": "Unified white-box source analyzer (whitebox_audit): combines Vulnhuntr (local llama-swap) + Semgrep over local source/sourcemaps into deduplicated file:line candidates for Shannon or http_repeater.",
    "whitebox_audit": "Unified Vulnhuntr + Semgrep static call-graph & SAST analyzer emitting deduplicated file:line vulnerability candidates and advisory leads.",
    "hexstrike_ai": "Managed loopback-only HexStrike AI bridge (hexstrikectl: health/list-tools/invoke/stop) with ScopeGuard, RAM gate, idle auto-shutdown, and curated web/API/intelligence/workflow endpoints.",
    "hexstrike_mcp": "Alias for hexstrike_ai managed loopback bridge (hexstrikectl).",
    "hexstrikectl": "Loopback lifecycle controller for HexStrike AI (health, list-tools, invoke <tool> <json>, stop).",
    "promptfoo": "Secondary LLM/AI application red-teaming and prompt-injection evaluation harness.",
    "garak": "Secondary LLM vulnerability scanner for AI endpoints.",
    # Capabilities shipped by this harness that previously rendered as the generic fallback
    # "Host security tool for layer 'X'." — the planner could not tell what they do at all.
    "race_engine": (
        "HTTP/1.1 single-packet and HTTP/2 stream race engine: fires a burst of N concurrent streams at one "
        "state-changing endpoint in a single RTT, then reads the state back. Valid --mode values: run, status, "
        "recheck; --protocol auto|h2|h1; the state oracle is --read-path + --read-field."
    ),
    "oast_daemon": (
        "Out-of-band (OOB) canary engine for blind injection: mints per-mission canary labels on a live "
        "interactsh listener, you plant them, then polls and correlates callbacks to the mission and hypothesis. "
        "Valid --mode values: canary, daemon, poll, events, stop."
    ),
    "autorize_engine": (
        "Autorization matrix engine: replays captured/declared request templates under a baseline and an attacker "
        "identity (--account-label/--b-label) and reports the ALLOW/DENY diff per variant (BOLA, BFLA, mass "
        "assignment, missing function-level auth). Valid --mode values: run, status, recheck."
    ),
    "deep_profiler": (
        "Built-in stack and component fingerprinter: extracts technologies and component/version nodes from "
        "responses, headers and JS, then matches them against known-exploited vulnerabilities."
    ),
    "http_replay": (
        "Deterministic raw-request repeater: re-sends the mission's captured requests from its manifest (optionally "
        "mutated) and records the exact response, so a suspected finding becomes an auditable request/response pair."
    ),
    "poc_sandbox_exec": (
        "Executes a self-contained proof-of-concept script from the mission manifest against the live target inside "
        "the sandbox and captures its output as evidence (it does not write the PoC itself)."
    ),
}


def _parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    """Extract simple YAML frontmatter (--- ... ---) if present."""
    if not text.startswith("---"):
        return {}, text
    m = re.match(r"^---\s*\n(.*?)\n---\s*\n?(.*)$", text, re.DOTALL)
    if not m:
        return {}, text
    meta: dict[str, str] = {}
    for ln in m.group(1).splitlines():
        if ":" in ln:
            k, _, v = ln.partition(":")
            meta[k.strip().lower()] = v.strip().strip("\"'")
    return meta, m.group(2).strip()


class MarkdownBrain:
    """Dynamically loads `program.md`, `playbooks/*.md`, and `skills/*/SKILL.md` with mtime caching."""

    def __init__(self, repo_root: Path | None = None, *, program_md_path: Path | None = None) -> None:
        self.repo_root = Path(repo_root or REPO_ROOT)
        self.program_md_path = Path(program_md_path or (self.repo_root / "program.md"))
        self.playbooks_dir = self.repo_root / "playbooks"
        self.skills_dir = self.repo_root / "skills"
        self._cache: dict[Path, tuple[float, str]] = {}

    def _read_cached(self, path: Path) -> str:
        if not path.exists() or not path.is_file():
            return ""
        try:
            mtime = path.stat().st_mtime
            cached = self._cache.get(path)
            if cached is not None and cached[0] == mtime:
                return cached[1]
            text = path.read_text(encoding="utf-8").strip()
            self._cache[path] = (mtime, text)
            return text
        except OSError:
            return ""

    def load_program_md(self) -> str:
        return self._read_cached(self.program_md_path)

    def list_playbooks(self) -> list[str]:
        if not self.playbooks_dir.exists():
            return []
        return sorted(p.stem for p in self.playbooks_dir.glob("*.md") if p.is_file())

    def load_playbook(self, name: str) -> str:
        stem = name.removesuffix(".md").strip()
        if not stem:
            return ""
        return self._read_cached(self.playbooks_dir / f"{stem}.md")

    def get_playbook(self, name: str, *, max_chars: int | None = None) -> str:
        """Load a playbook by name and optionally truncate to `max_chars`."""
        text = self.load_playbook(name)
        if not text:
            return ""
        if max_chars is not None and max_chars > 0 and len(text) > max_chars:
            return text[: max_chars - 24].rstrip() + "\n...[playbook truncated]"
        return text

    def list_skills(self) -> list[dict[str, str]]:
        if not self.skills_dir.exists():
            return []
        out: list[dict[str, str]] = []
        for skill_md in sorted(self.skills_dir.glob("*/SKILL.md")):
            raw = self._read_cached(skill_md)
            meta, body = _parse_frontmatter(raw)
            sname = meta.get("name") or skill_md.parent.name
            out.append(
                {
                    "name": sname,
                    "dir": skill_md.parent.name,
                    "description": meta.get("description", ""),
                    "path": str(skill_md),
                    "chars": str(len(body)),
                }
            )
        return out

    def load_skill(self, identifier: str) -> dict[str, Any] | None:
        key = (identifier or "").strip().lstrip("/").lower()
        if not key or not self.skills_dir.exists():
            return None
        direct = self.skills_dir / key / "SKILL.md"
        if direct.exists():
            raw = self._read_cached(direct)
            meta, body = _parse_frontmatter(raw)
            return {"name": meta.get("name") or key, "meta": meta, "body": body, "path": str(direct)}
        for skill_md in sorted(self.skills_dir.glob("*/SKILL.md")):
            raw = self._read_cached(skill_md)
            meta, body = _parse_frontmatter(raw)
            sname = (meta.get("name") or skill_md.parent.name).lower()
            if sname == key or skill_md.parent.name.lower() == key:
                return {"name": sname, "meta": meta, "body": body, "path": str(skill_md)}
        return None

    def compose_strategy_prompt(
        self,
        *,
        workflow: str = "",
        playbooks: tuple[str, ...] = ("bounty-strategy", "tool-selection", "finding-chaining"),
        include_program_md: bool = False,
        max_chars: int = 7500,
    ) -> str:
        """Assemble the active Markdown instructions for an LLM planning/reasoning turn."""
        chunks: list[str] = []
        if include_program_md:
            prog = self.load_program_md()
            if prog:
                chunks.append(prog[:3200])

        if workflow:
            sk = self.load_skill(workflow)
            if sk and sk.get("body"):
                chunks.append(f"## Active Skill Playbook (`skills/{workflow}/SKILL.md`)\n{sk['body'][:1600]}")

        for pb in playbooks:
            text = self.load_playbook(pb)
            if text:
                chunks.append(text[:2000])

        combined = "\n\n".join(chunks).strip()
        if len(combined) > max_chars:
            combined = combined[: max_chars - 24].rstrip() + "\n...[playbook truncated]"
        return combined

    def inventory(self) -> dict[str, Any]:
        return {
            "program_md": {
                "path": str(self.program_md_path),
                "exists": self.program_md_path.exists(),
                "chars": len(self.load_program_md()),
            },
            "playbooks": [
                {"name": name, "path": str(self.playbooks_dir / f"{name}.md"), "chars": len(self.load_playbook(name))}
                for name in self.list_playbooks()
            ],
            "skills": self.list_skills(),
        }


@dataclass
class ToolCatalogEntry:
    name: str
    category: str  # builtin_probe | secondary_harness | host_tool | auto_discovered
    layer: str
    ready: bool
    risk: str
    is_heavy: bool
    best_for: str
    arg_contract: str = ""  # exact accepted CLI surface (built-in probes)
    # --- Capability contract (see harness/core/capability_contract.py) --------------------
    # Everything below is derived from the code that actually runs, never from aspiration:
    # `proves` tokens are real `verifier_type` strings this tool emits AND that
    # DeterministicVerifier can certify; `needs`/`useless_when` say when calling it cannot help.
    aliases: list[str] = field(default_factory=list)
    proves: list[str] = field(default_factory=list)
    evidences: list[str] = field(default_factory=list)
    needs: list[str] = field(default_factory=list)
    useless_when: list[str] = field(default_factory=list)
    cost: str = ""
    use_for: str = ""
    notes: list[str] = field(default_factory=list)
    proof_ceiling: str = "NONE"
    relevance: int = 1  # 3 = can certify a reward-qualifying finding, 2 = advisory findings, 1 = evidence only

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "category": self.category,
            "layer": self.layer,
            "ready": self.ready,
            "risk": self.risk,
            "is_heavy": self.is_heavy,
            "best_for": self.best_for,
            "arg_contract": self.arg_contract,
            "aliases": list(self.aliases),
            "proves": list(self.proves),
            "evidences": list(self.evidences),
            "needs": list(self.needs),
            "useless_when": list(self.useless_when),
            "cost": self.cost,
            "use_for": self.use_for,
            "notes": list(self.notes),
            "proof_ceiling": self.proof_ceiling,
            "relevance": self.relevance,
        }


def _describe(low: str, adapter: Any, contract: CapabilityContract, layer: str) -> str:
    """One-line 'what this is', resolved canonically, never a generic placeholder when we know better."""
    for key in (low, *(str(a).lower() for a in getattr(adapter, "aliases", ()) or ())):
        text = TOOL_CAPABILITY_DESCRIPTIONS.get(key)
        if text:
            return text
    text = str(getattr(adapter, "description", "") or "").strip()
    return text or contract.use_for or f"Host security tool for layer '{layer}'."


def build_live_tool_catalog(
    adapters: AdapterRegistry,
    *,
    check_availability: bool = True,
) -> list[ToolCatalogEntry]:
    """Introspect AdapterRegistry to produce a live capability catalog for LLM reasoning.

    One entry per *capability*, keyed by the adapter's canonical name: registry aliases resolve to the
    same adapter object and are listed once on that entry instead of inflating the tool count (the
    same binary announced five times reads as five options and wastes planner attention).
    """
    entries: list[ToolCatalogEntry] = []
    by_identity: dict[int, ToolCatalogEntry] = {}
    alias_of: dict[int, list[str]] = {}
    seen_canonical: set[str] = set()

    for name in adapters.list_tools():
        low = name.strip().lower()
        if not low:
            continue
        try:
            adapter = adapters.get(name)
        except Exception:
            continue
        identity = id(adapter)
        canonical = str(getattr(adapter, "name", "") or "").strip().lower() or low
        if identity in by_identity:
            entry = by_identity[identity]
            if low != entry.name and low not in entry.aliases:
                entry.aliases.append(low)
            continue
        if canonical in seen_canonical:
            continue
        seen_canonical.add(canonical)

        if canonical in BUILTIN_PROBES:
            ready = True
            category = "builtin_probe"
        else:
            try:
                ready = True if not check_availability else bool(adapter.binary_available())
            except Exception:
                ready = False
            if canonical in SECONDARY_HARNESSES:
                category = "secondary_harness"
            elif getattr(adapter, "__class__", None).__name__ == "GenericCliAdapter":
                category = "auto_discovered"
            else:
                category = "host_tool"

        layer = str(getattr(adapter, "layer", "general") or "general")
        risk = str(getattr(getattr(adapter, "default_risk", None), "value", "LOW"))
        is_heavy = bool(getattr(adapter, "is_heavy", False)) or category == "secondary_harness"
        cap = contract_for_tool(canonical, auto_discovered=category == "auto_discovered")
        contract = ""
        probe = getattr(adapter, "arg_contract", None)
        if callable(probe):
            try:
                contract = str(probe() or "")
            except Exception:
                contract = ""
        entry = ToolCatalogEntry(
            name=canonical,
            category=category,
            layer=layer,
            ready=ready,
            risk=risk,
            is_heavy=is_heavy,
            best_for=_describe(canonical, adapter, cap, layer),
            arg_contract=contract,
            aliases=[str(a).lower() for a in (getattr(adapter, "aliases", ()) or ()) if str(a).lower() != canonical],
            proves=list(cap.proves),
            evidences=list(cap.evidences),
            needs=list(cap.needs),
            useless_when=list(cap.useless_when),
            cost=cap.cost,
            use_for=cap.use_for,
            notes=list(cap.notes),
            proof_ceiling=cap.proof_ceiling(),
            relevance=cap.relevance(),
        )
        alias_of[identity] = entry.aliases
        by_identity[identity] = entry
        entries.append(entry)

    # Sort: builtin probes first, then ready host tools, then ready secondary harnesses, then
    # auto-discovered; inside a group by proof power (what it can certify) and then by name.
    cat_order = {"builtin_probe": 0, "host_tool": 1, "secondary_harness": 2, "auto_discovered": 3}
    entries.sort(key=lambda e: (not e.ready, cat_order.get(e.category, 9), -e.relevance, e.name))
    return entries


def _entry_lines(e: ToolCatalogEntry, *, verbose: bool) -> list[str]:
    """Prompt lines for one capability. `accepts:` stays the first sub-line (tests depend on it)."""
    flags = f"layer={e.layer}, risk={e.risk}, proves={e.proof_ceiling}"
    if e.is_heavy:
        flags += ", heavy"
    lines = [f"- `{e.name}` [{flags}]: {e.best_for}"]
    if e.arg_contract:
        lines.append(f"  accepts: {e.arg_contract}")
    if e.aliases:
        lines.append(f"  aliases (same tool): {', '.join(e.aliases)}")
    lines.append("  proves: " + (", ".join(e.proves) if e.proves else "nothing directly (evidence-only tool)"))
    if verbose and e.evidences:
        lines.append("  records as evidence: " + ", ".join(e.evidences))
    if e.needs:
        lines.append("  needs first: " + ", ".join(e.needs))
    if e.useless_when:
        lines.append("  USELESS WHEN: " + "; ".join(e.useless_when))
    if e.cost and (verbose or e.relevance >= 2):
        lines.append("  cost: " + e.cost)
    if verbose and e.use_for:
        lines.append("  use for: " + e.use_for)
    if verbose:
        for note in e.notes:
            lines.append("  note: " + note)
    return lines


def format_tool_catalog_for_prompt(
    adapters: AdapterRegistry,
    *,
    target_kind: str = "url",
    check_availability: bool = True,
    max_tools: int = 45,
    runtime_facts: dict[str, Any] | None = None,
    verbose_contracts: bool = False,
    include_decision_rules: bool = True,
) -> str:
    """Render a concise, LLM-friendly catalog of READY tools, scripts, and secondary harnesses.

    Rendering rules that exist because of observed planner mistakes:
    * capabilities are deduplicated by adapter identity (aliases listed once, honest ready count);
    * nothing that can certify a Tier-A finding is ever truncated away, and groups are ranked by
      proof power instead of alphabetically (an alphabetical cap hid race_engine and oast_daemon);
    * every row states what it can prove, what it needs first, and when it is useless.
    """
    all_entries = build_live_tool_catalog(adapters, check_availability=check_availability)
    entries = [e for e in all_entries if e.ready]
    if not entries:
        return "No ready tools discovered."

    builtins = [e for e in entries if e.category == "builtin_probe"]
    harnesses = [e for e in entries if e.category == "secondary_harness"]
    host_tools = [e for e in entries if e.category == "host_tool"]
    auto_tools = [e for e in entries if e.category == "auto_discovered"]
    alias_count = sum(len(e.aliases) for e in entries)

    lines: list[str] = [
        f"## Live Capabilities & Secondary Harnesses on This Host "
        f"({len(entries)} distinct READY tools for target_kind={target_kind}; {alias_count} aliases folded in)",
        "Each row states what the tool CAN PROVE (proof tier), what it NEEDS first, and when it is "
        "USELESS — pick by proof power and satisfied needs, not by tool familiarity.",
    ]
    if include_decision_rules:
        lines.append(decision_rules_text())

    budget = max(0, int(max_tools))
    used_codes: set[str] = set()

    def emit(group: list[ToolCatalogEntry], *, cap_exempt: bool, verbose: bool) -> list[str]:
        nonlocal budget
        out: list[str] = []
        omitted: list[str] = []
        for e in group:
            if not (cap_exempt or e.relevance >= 3) and budget <= 0:
                omitted.append(e.name)
                continue
            budget -= 1
            used_codes.update(e.needs)
            out.extend(_entry_lines(e, verbose=verbose or verbose_contracts))
        if omitted:
            out.append(f"  (not detailed, still available: {', '.join(omitted)})")
        return out

    if builtins:
        lines.append("### Built-In Probes (fast, always ready, no external binary)")
        lines.extend(emit(builtins, cap_exempt=True, verbose=True))
    if host_tools:
        lines.append("### Installed Security Tools (ranked by what they can certify)")
        lines.extend(emit(host_tools, cap_exempt=False, verbose=False))
    if harnesses:
        lines.append("### Secondary Autonomous Harnesses (deploy on a concrete lead, never on a blank target)")
        lines.extend(emit(harnesses, cap_exempt=True, verbose=True))
    if auto_tools and budget > 0:
        shown = auto_tools[:budget]
        lines.append(f"### Additional Auto-Discovered Host Binaries ({len(auto_tools)} ready)")
        lines.append(", ".join(f"`{e.name}`" for e in shown))
        if len(auto_tools) > len(shown):
            lines.append(f"(undetailed: {', '.join(e.name for e in auto_tools[len(shown):])})")
        lines.append(
            "  Auto-discovered binaries can only certify what their output maps to (typically "
            "cve_kev_match@TIER_B); if the runner does not know the binary it reports TOOL_UNAVAILABLE."
        )

    if used_codes:
        lines.append("### What `needs first` codes mean")
        lines.append(precondition_glossary_text(only=used_codes))

    facts_block = render_runtime_facts(runtime_facts or {})
    if facts_block:
        lines.append(facts_block)
    return "\n".join(lines)
