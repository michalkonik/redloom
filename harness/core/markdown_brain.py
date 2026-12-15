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
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from harness.adapters.registry import AdapterRegistry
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
    "http_probe": "Built-in zero-dep HTTP/HTTPS probe. Valid --mode values: recon, auth-diff, idor, sqli.",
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
    "jwt_tool": "First-class JWT auditor: decodes tokens (or loads from --session-file), audits alg:none / kid / jku / x5u / weak HMAC secrets, and emits structured findings + modified test tokens.",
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
        }


def build_live_tool_catalog(
    adapters: AdapterRegistry,
    *,
    check_availability: bool = True,
) -> list[ToolCatalogEntry]:
    """Introspect AdapterRegistry to produce a live capability catalog for LLM reasoning."""
    entries: list[ToolCatalogEntry] = []
    seen: set[str] = set()
    for name in adapters.list_tools():
        low = name.strip().lower()
        if not low or low in seen:
            continue
        seen.add(low)
        try:
            adapter = adapters.get(name)
        except Exception:
            continue
        if low in BUILTIN_PROBES:
            ready = True
            category = "builtin_probe"
        else:
            try:
                ready = True if not check_availability else bool(adapter.binary_available())
            except Exception:
                ready = False
            if low in SECONDARY_HARNESSES:
                category = "secondary_harness"
            elif getattr(adapter, "__class__", None).__name__ == "GenericCliAdapter":
                category = "auto_discovered"
            else:
                category = "host_tool"

        layer = str(getattr(adapter, "layer", "general") or "general")
        risk = str(getattr(getattr(adapter, "default_risk", None), "value", "LOW"))
        is_heavy = bool(getattr(adapter, "is_heavy", False)) or category == "secondary_harness"
        desc = (
            TOOL_CAPABILITY_DESCRIPTIONS.get(low)
            or str(getattr(adapter, "description", "") or "").strip()
            or f"Host security tool for layer '{layer}'."
        )
        contract = ""
        probe = getattr(adapter, "arg_contract", None)
        if callable(probe):
            try:
                contract = str(probe() or "")
            except Exception:
                contract = ""
        entries.append(
            ToolCatalogEntry(
                name=name,
                category=category,
                layer=layer,
                ready=ready,
                risk=risk,
                is_heavy=is_heavy,
                best_for=desc,
                arg_contract=contract,
            )
        )
    # Sort: builtin probes first, then ready host tools, then ready secondary harnesses, then auto-discovered
    cat_order = {"builtin_probe": 0, "host_tool": 1, "secondary_harness": 2, "auto_discovered": 3}
    entries.sort(key=lambda e: (not e.ready, cat_order.get(e.category, 9), e.name))
    return entries


def format_tool_catalog_for_prompt(
    adapters: AdapterRegistry,
    *,
    target_kind: str = "url",
    check_availability: bool = True,
    max_tools: int = 45,
) -> str:
    """Render a concise, LLM-friendly catalog of READY tools, scripts, and secondary harnesses."""
    entries = [e for e in build_live_tool_catalog(adapters, check_availability=check_availability) if e.ready]
    if not entries:
        return "No ready tools discovered."

    builtins = [e for e in entries if e.category == "builtin_probe"]
    harnesses = [e for e in entries if e.category == "secondary_harness"]
    host_tools = [e for e in entries if e.category == "host_tool"]
    auto_tools = [e for e in entries if e.category == "auto_discovered"]

    lines: list[str] = [
        f"## Live Accessible Tools & Secondary Harnesses on This Host ({len(entries)} READY for target_kind={target_kind})",
        "Choose whichever READY tool or secondary harness best advances the bounty reward goal:",
    ]
    if builtins:
        lines.append("### Built-In Probes (fast, always ready)")
        for e in builtins[:10]:
            lines.append(f"- `{e.name}` [layer={e.layer}, risk={e.risk}]: {e.best_for}")
            if e.arg_contract:
                lines.append(f"  accepts: {e.arg_contract}")
    if host_tools:
        lines.append("### Installed Security Tools")
        for e in host_tools[:20]:
            lines.append(f"- `{e.name}` [layer={e.layer}, risk={e.risk}]: {e.best_for}")
    if harnesses:
        lines.append("### Secondary Autonomous Harnesses (deploy on promising leads)")
        for e in harnesses[:10]:
            lines.append(f"- `{e.name}` [layer={e.layer}, heavy={e.is_heavy}]: {e.best_for}")
    remaining = max(0, max_tools - len(builtins[:10]) - len(host_tools[:20]) - len(harnesses[:10]))
    if auto_tools and remaining > 0:
        names = ", ".join(f"`{e.name}`" for e in auto_tools[:remaining])
        lines.append(f"### Additional Auto-Discovered Host Binaries ({len(auto_tools)} ready)")
        lines.append(names)
    return "\n".join(lines)
