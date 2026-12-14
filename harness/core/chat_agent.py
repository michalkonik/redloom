"""Iterative ReAct Operator Chat Agent for redloom.

Whenever the operator asks a question or requests an investigation / pen-test of a
host, LAN device, subnet, or web application, this agent:
  1. Evaluates the request against the live catalog of installed host & security tools.
  2. Plans and invokes relevant tools one by one in an iterative Reason -> Act -> Observe
     loop, dynamically pivoting based on discovered ports, services, and banners.
  3. Enforces ScopeGuard, non-destructive policy, ResourceGuard RAM limits, and
     operator Stop controls on every single tool invocation.
  4. Streams every reasoning step and tool result live to the UI and Event Log, then
     synthesizes a structured, evidence-backed report for the operator.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import shutil
import socket
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

from urllib.parse import urlparse

from harness.adapters.registry import AdapterRegistry
from harness.config import HarnessConfig
from harness.core.bounty_docs import (
    BountyProgramLibrary,
    is_bounty_portal_url,
    parse_account_details_from_text,
)
from harness.core.dossier import TargetDossierStore
from harness.core.event_log import EventCategory, EventLogger
from harness.core.host_doctor import HostDoctor
from harness.core.markdown_brain import MarkdownBrain, format_tool_catalog_for_prompt
from harness.core.planner import detect_command_type
from harness.core.profile_library import BOUNTY_ID_RE, PROFILE_ID_RE, ProfileLibrary
from harness.core.resource_guard import ResourceGuard
from harness.core.runner import ToolExecutorFn
from harness.llm.router import LlamaSwapRouter
from harness.models import Allowlist, AutonomyMode, RiskLevel, StructuredToolResult
from harness.policy.audit import AuditLogger
from harness.policy.scope_guard import ScopeGuard, ScopeViolationError


URL_RE = re.compile(r"https?://[^\s<>\"'`,;]+", re.IGNORECASE)
CIDR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|dev|app|local|internal|lan|home|arpa|ai|co|pl|eu|uk|de)\b",
    re.IGNORECASE,
)

DISCOVERY_HINTS = (
    "list all the devices",
    "list devices",
    "devices on the current",
    "devices on my",
    "devices on the lan",
    "devices on lan",
    "current wifi",
    "current network",
    "who is on my network",
    "discover devices",
    "scan lan",
    "show lan",
    "arp table",
    "local devices",
    "neighbors",
)

INFO_QUESTION_HINTS = (
    "what tools",
    "which tools",
    "accessible tools",
    "installed tools",
    "configuration",
    "config",
    "what models",
    "which model",
    "permissions",
    "limitations",
    "capabilities",
    "about the host",
    "host specs",
    "how much ram",
    "my network",
    "network interfaces",
    "ip address",
    "what can you",
    "help",
)

INVESTIGATION_VERBS = (
    "investigate",
    "inspect",
    "enumerate",
    "fingerprint",
    "explore",
    "analyze",
    "analyse",
    "pen-test",
    "pentest",
    "assess",
    "scan",
    "audit",
    "probe",
    "check ",
    "test ",
    "target ",
    "find out",
    "info about",
    "information about",
    "details about",
    "what is running on",
    "ports on",
    "services on",
    "look into",
    "recon",
    "find vulnerabilities",
    "find a way",
    "/pen-test-",
)

FULL_CAMPAIGN_HINTS = (
    "multi-hour",
    "long campaign",
    "full autonomous campaign",
    "start a mission",
    "launch a mission",
    "background mission",
)

# Deep-investigation requests route to the bounded deep-assessment loop (the mission
# engine) instead of a quick ephemeral ReAct turn; budget: mission.min/max_iterations.
DEEP_INVESTIGATION_HINTS = (
    "deep investigation",
    "deep investigate",
    "deep dive",
    "deep-dive",
    "deep assessment",
    "deep scan",
    "exhaustive",
    "thorough",
    "full audit",
    "full assessment",
    "leave no stone",
)

BOUNTY_PURSUIT_HINTS = (
    "earn",
    "win ",
    "pursue",
    "hunt",
    "bounty reward",
    "get the reward",
    "get reward",
    "claim",
    "hack",
    "exploit",
    "attack",
    "pen-test",
    "pentest",
    "assess",
    "audit",
    "start ",
    "run ",
    "launch",
    "go after",
    "find a way",
    "change the tier",
    "escalate",
    "test ",
)

BOUNTY_INSPECT_HINTS = (
    "what bounties",
    "list bounties",
    "show bounties",
    "which bounties",
    "what programs",
    "list programs",
    "summarize",
    "summary of",
    "show me",
    "read ",
    "what is in",
    "what's in",
    "rules for",
    "scope of",
    "guardrails for",
    "accounts for",
    "tell me about",
    "describe ",
)

BOUNTY_UPDATE_PHRASES = (
    "add information",
    "add info",
    "add note",
    "add a note",
    "add notes",
    "add details",
    "add detail",
    "add to ",
    "add that ",
    "update the bounty",
    "update bounty",
    "update description",
    "update the description",
    "edit the bounty",
    "edit bounty",
    "edit description",
    "edit the description",
    "modify the bounty",
    "modify bounty",
    "revise the bounty",
    "revise bounty",
    "append to ",
    "append information",
    "record in ",
    "note in ",
    "save in ",
    "put in ",
    "write in ",
    "change the description",
    "change description",
    "fix the description",
    "correct the description",
    "enrich ",
    "remove from ",
    "delete from ",
    "dodaj informacje",
    "dodaj notatke",
    "dodaj notatkę",
    "zaktualizuj ",
    "zmień opis",
    "zmien opis",
)

BOUNTY_NEGATION_OR_DEFER_HINTS = (
    "don't start",
    "dont start",
    "do not start",
    "don't run",
    "dont run",
    "do not run",
    "don't scan",
    "dont scan",
    "do not scan",
    "don't launch",
    "dont launch",
    "do not launch",
    "before we start",
    "before starting",
    "before running",
    "wait before",
    "not yet",
    "hold off",
)

HTTP_PORTS = {80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 3000, 5000, 9000, 9443}
TLS_PORTS = {443, 8443, 9443}
SMB_PORTS = {139, 445}

INTENT_ROUTING_SCHEMA: dict[str, Any] = {
    "title": "OperatorChatIntent",
    "type": "object",
    "required": ["intent", "reason"],
    "properties": {
        "intent": {
            "type": "string",
            "enum": [
                "update_bounty_document",
                "create_bounty_document",
                "add_bounty_account",
                "start_bounty_mission",
                "inspect_bounty",
                "investigate",
                "discovery",
                "steer_mission",
                "question",
                "clarify",
            ],
        },
        "skill": {"type": "string"},
        "bounty_id": {"type": "string"},
        "target": {"type": "string"},
        "reason": {"type": "string"},
    },
}

AGENT_ACTION_SCHEMA: dict[str, Any] = {
    "title": "AgentStep",
    "type": "object",
    "required": ["action", "thought"],
    "properties": {
        "action": {"type": "string", "enum": ["call_tool", "final_answer", "start_mission"]},
        "thought": {"type": "string"},
        "tool": {"type": "string"},
        "target": {"type": "string"},
        "args": {"type": "array", "items": {"type": "string"}},
        "rationale": {"type": "string"},
        "final_report": {"type": "string"},
    },
}

EventCallback = Callable[[str, dict[str, Any]], Awaitable[None] | None]


@dataclass
class ToolRunRecord:
    step: int
    tool: str
    target: str
    args: list[str]
    exit_code: int
    duration_s: float
    summary: str
    stdout_excerpt: str = ""
    stderr_excerpt: str = ""
    discovered_ports: list[dict[str, Any]] = field(default_factory=list)
    discovered_endpoints: list[str] = field(default_factory=list)
    candidate_findings: list[dict[str, Any]] = field(default_factory=list)
    error_kind: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "tool": self.tool,
            "target": self.target,
            "args": self.args,
            "exit_code": self.exit_code,
            "duration_s": round(self.duration_s, 2),
            "summary": self.summary,
            "stdout_excerpt": self.stdout_excerpt,
            "stderr_excerpt": self.stderr_excerpt,
            "discovered_ports": self.discovered_ports,
            "discovered_endpoints": self.discovered_endpoints,
            "candidate_findings": self.candidate_findings,
            "error_kind": self.error_kind,
        }


@dataclass
class ChatTurnResult:
    reply: str
    intent: str  # question | discovery | investigation | start_mission | steer_mission
    detected_target: str = ""
    detected_cidrs: list[str] = field(default_factory=list)
    detected_hosts: list[str] = field(default_factory=list)
    detected_urls: list[str] = field(default_factory=list)
    should_start_mission: bool = False
    should_steer_mission: bool = False
    tool_runs: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")


def extract_target_from_text(text: str) -> tuple[str, list[str], list[str], list[str]]:
    """Extract (primary_target, cidrs, hosts, urls) from a natural-language operator prompt."""
    urls = [u.rstrip(".,;:)") for u in URL_RE.findall(text)]
    cidrs = CIDR_RE.findall(text)
    ips: list[str] = []
    for ip in IPV4_RE.findall(text):
        try:
            ipaddress.IPv4Address(ip)
            if not any(ip in c for c in cidrs):
                ips.append(ip)
        except ValueError:
            pass
    # Strip email addresses before domain matching so user@gmail.com is not mistaken for a network target
    text_no_emails = EMAIL_RE.sub("", text)
    domains = [d for d in DOMAIN_RE.findall(text_no_emails) if not any(d in u for u in urls)]

    if urls:
        return urls[0], cidrs, ips + domains, urls
    if cidrs:
        return cidrs[0], cidrs, ips + domains, urls
    if ips:
        return ips[0], cidrs, ips + domains, urls
    if domains:
        return domains[0], cidrs, domains, urls
    return "", [], [], []


def inspect_local_network() -> dict[str, Any]:
    """Read-only inspection of host network interfaces, active WiFi SSID, and ARP neighbors."""
    info: dict[str, Any] = {
        "interfaces": [],
        "wifi_ssid": "",
        "local_subnets": [],
        "neighbors": [],
    }

    if shutil.which("ip"):
        try:
            out = subprocess.run(
                ["ip", "-4", "-o", "addr", "show"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            ).stdout
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    iface = parts[1]
                    cidr = parts[3]
                    if iface == "lo" or cidr.startswith("127."):
                        continue
                    net = str(ipaddress.ip_network(cidr, strict=False))
                    info["interfaces"].append({"interface": iface, "address": cidr, "subnet": net})
                    if net not in info["local_subnets"] and not iface.startswith(("docker", "br-", "veth")):
                        info["local_subnets"].append(net)
        except Exception:
            pass

        try:
            neigh = subprocess.run(
                ["ip", "-4", "neigh", "show"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            ).stdout
            for line in neigh.splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    ip = parts[0]
                    dev = parts[parts.index("dev") + 1] if "dev" in parts else ""
                    mac = parts[parts.index("lladdr") + 1] if "lladdr" in parts else "unknown"
                    state = parts[-1]
                    if dev.startswith(("docker", "br-", "veth")) or state == "FAILED":
                        continue
                    info["neighbors"].append({"ip": ip, "mac": mac, "interface": dev, "state": state})
        except Exception:
            pass

    if shutil.which("nmcli"):
        try:
            wifi = subprocess.run(
                ["nmcli", "-t", "-f", "ACTIVE,SSID,DEVICE", "dev", "wifi"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            ).stdout
            for line in wifi.splitlines():
                if line.startswith("yes:"):
                    segs = line.split(":")
                    if len(segs) >= 2:
                        info["wifi_ssid"] = segs[1]
                        break
        except Exception:
            pass

    return info


class OperatorChatAgent:
    """Iterative ReAct tool-calling agent for flexible Q&A, LAN/device/app investigations, and mission control."""

    def __init__(
        self,
        *,
        config: HarnessConfig,
        router: LlamaSwapRouter,
        resource_guard: ResourceGuard,
        tools_root: Path,
        adapters: AdapterRegistry | None = None,
        event_logger: EventLogger | None = None,
        on_ui_event: EventCallback | None = None,
        custom_executor: ToolExecutorFn | None = None,
        dossier: TargetDossierStore | None = None,
        profile_library: ProfileLibrary | None = None,
        bounty_library: BountyProgramLibrary | None = None,
        max_iterations: int = 10,
    ) -> None:
        self.config = config
        self.router = router
        self.resource_guard = resource_guard
        self.tools_root = Path(tools_root)
        self.dossier = dossier or TargetDossierStore(self.tools_root / "logs" / "target_dossier.json")
        self.profile_library = profile_library
        self.bounty_library = bounty_library
        self.doctor = HostDoctor(tools_root=self.tools_root)
        self.adapters = adapters or AdapterRegistry(
            auto_discover=bool(getattr(config.offensive, "auto_discover_installed_tools", True)),
            tools_root=self.tools_root,
        )
        self.brain = MarkdownBrain(program_md_path=config.paths.resolve_program_md())
        self.offensive_mode: str = str(getattr(config.offensive, "default_mode", "aggressive"))
        self.event_logger = event_logger
        self.on_ui_event = on_ui_event
        self.custom_executor = custom_executor
        self.max_iterations = max(1, int(max_iterations))
        self.history: list[dict[str, str]] = []
        self.last_detected_target: str = ""
        self.last_discovered_devices: list[dict[str, str]] = []
        self.pending_bounty_confirmation: dict[str, Any] | None = None
        self.pending_bounty_draft: dict[str, Any] | None = None
        self.last_session_bounty_id: str = ""
        self.pending_mission_intake: dict[str, Any] | None = None
        self._stop_requested = False
        self.is_running = False
        self.active_tool: str = ""
        self.active_phase: str = "IDLE"
        self.current_plan: list[dict[str, Any]] = []
        self.tool_runtime_state: dict[str, dict[str, Any]] = {}

    def stop(self) -> None:
        self._stop_requested = True

    async def _emit(self, event_type: str, payload: dict[str, Any]) -> None:
        if self.on_ui_event is None:
            return
        res = self.on_ui_event(event_type, payload)
        if asyncio.iscoroutine(res):
            await res

    def _gather_live_context(self, active_mission: dict[str, Any] | None = None) -> dict[str, Any]:
        mem = self.resource_guard.sample_memory()
        llm_base_url = self.router.config.base_url if self.router is not None else self.config.llm.base_url
        diag = self.doctor.diagnose(extra_llm_endpoints=[llm_base_url])
        net = inspect_local_network()
        installed_tools = [t["name"] for t in diag.tools if t["installed"]]
        broken_tools = [
            {"name": t["name"], "error": t.get("error", ""), "location": t.get("location", "")}
            for t in diag.tools
            if t.get("status") == "BROKEN"
        ]
        missing_tools = [t["name"] for t in diag.tools if t.get("status") == "MISSING"]
        return {
            "host": {
                "os": f"{diag.os_name} {diag.architecture}",
                "cpu_count": diag.cpu_count,
                "ram": mem.to_dict(),
                "disk_free_gb": round(diag.disk_free_gb, 1),
                "docker_ready": diag.docker_daemon_ready,
                "kali_image_present": diag.kali_image_present,
                "wifi_monitor_capable": diag.wifi_monitor_capable,
            },
            "network": net,
            "llm": {
                "base_url": llm_base_url,
                "roles": self.router.role_assignments if self.router is not None else {},
                "single_model_mode": self.router.single_model_mode if self.router is not None else True,
                "parallel_capacity": self.router.get_parallel_capacity() if self.router is not None else {},
                "available_models": [m["id"] for m in self.router.get_cached_models()] if self.router is not None else [],
            },
            "tools": {
                "installed_count": len(installed_tools),
                "installed": installed_tools,
                "broken_count": len(broken_tools),
                "broken": broken_tools,
                "missing_count": len(missing_tools),
                "missing": missing_tools,
            },
            "policy_and_limitations": {
                "loopback_only_ui": f"http://{self.config.server.host}:{self.config.server.port}",
                "zero_cloud_llm": True,
                "offensive_mode": self.offensive_mode,
                "non_destructive_only": self.offensive_mode != "full-spectrum",
                "third_party_platforms_probing": (
                    "ACTIVE probing authorized on allowlisted targets (operator offensive_mode)"
                    if self.offensive_mode in ("aggressive", "full-spectrum")
                    else "posture mode: passive/local/DNS/OSINT checks on third-party platforms; set offensive_mode=aggressive to unlock active probing"
                ),
                "never_refuse_offensive_tools": True,
                "autonomy_modes": ["interactive", "semi-autonomous", "autonomous"],
                "docker_mem_limit": self.config.runner.docker_mem_limit,
            },
            "active_mission": active_mission,
            "last_detected_target": self.last_detected_target,
            "last_discovered_devices": self.last_discovered_devices[:20],
            "vault_bounties": (
                self.bounty_library.get_vault_bounty_index()
                if self.bounty_library is not None
                else []
            ),
            "vault_profiles": (
                [
                    {
                        "profile_id": p.get("profile_id", ""),
                        "bounty_id": p.get("bounty_id", ""),
                        "target": p.get("target", ""),
                        "last_updated": p.get("last_updated", ""),
                    }
                    for p in self.profile_library.list_profiles()[:15]
                ]
                if self.profile_library is not None
                else []
            ),
            "skills": [
                {
                    "command": f"/{str(sk.get('dir') or sk.get('name') or '').strip().lstrip('/')}",
                    "name": str(sk.get("name") or sk.get("dir") or "").strip(),
                    "description": str(sk.get("description") or "").strip()[:220],
                }
                for sk in self.brain.list_skills()[:20]
            ],
            "session_auth_capabilities": {
                "browser_session_import": "Supported via UI top bar -> Sessions menu (import cookies/headers/storageState for Account A / Account B).",
                "auto_email_inbox_access": "Not built-in; RedLoom does not automatically log into external Gmail/email inboxes to read OTP codes. Operator can complete OTP login in their browser and import the authenticated session via Sessions.",
            },
        }

    def _build_tool_catalog(self, installed_set: set[str]) -> list[dict[str, Any]]:
        """Describe all callable tools (built-ins + installed security adapters + host-discovered tools) for the LLM."""
        catalog = [t for t in self._full_architecture_tools(installed_set) if t["ready"]]
        listed = {t["tool"] for t in catalog}
        # Every adapter registered on this host (incl. auto-discovered security binaries)
        # is surfaced so the planner can always reach ALL accessible relevant tools.
        seen_adapters: set[str] = set()
        for key in self.adapters.list_tools():
            adapter = self.adapters.get(key)
            if adapter.name.lower() in seen_adapters or adapter.name.lower() in listed:
                continue
            seen_adapters.add(adapter.name.lower())
            catalog.append(
                {
                    "tool": adapter.name,
                    "category": f"Registry/{adapter.layer}",
                    "description": f"Installed host security tool ({adapter.layer}); invoke with native CLI args.",
                    "example_args": [],
                    "risk_level": adapter.default_risk.value if hasattr(adapter.default_risk, "value") else str(adapter.default_risk),
                    "ready": True,
                    "status": "READY",
                    "active_detail": "",
                    "last_target": "",
                    "last_summary": "",
                    "last_duration_s": None,
                    "run_count": 0,
                }
            )
            listed.add(adapter.name.lower())
        return catalog

    def _full_architecture_tools(
        self,
        installed_set: set[str],
        tool_health: dict[str, dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        """Complete categorized tool & complex AI sub-harness inventory with live status."""
        from harness.core.attack_catalog import build_enriched_tool_catalog

        planned_tools = {
            str(step.get("tool") or "").lower()
            for step in self.current_plan
            if str(step.get("status") or "").upper() in ("PLANNED", "ADAPTED")
        }
        completed_tools = {
            str(step.get("tool") or "").lower()
            for step in self.current_plan
            if str(step.get("status") or "").upper() in ("DONE", "ERROR")
        }
        return build_enriched_tool_catalog(
            tools_root=self.tools_root,
            installed_set=installed_set,
            tool_health=tool_health,
            active_tool=self.active_tool,
            planned_tools=planned_tools,
            completed_tools=completed_tools,
            runtime_state=self.tool_runtime_state,
            force_ready=self.custom_executor is not None,
        )

    def get_architecture_snapshot(self, *, refresh: bool = False) -> dict[str, Any]:
        """Return live architecture graph state (core nodes, all tools/harnesses, attack types, dynamic plan)."""
        from harness.core.attack_catalog import build_live_attack_catalog

        diag = self.doctor.diagnose(extra_llm_endpoints=[self.router.config.base_url], refresh=refresh)
        installed_set = {t["name"] for t in diag.tools if t["installed"]}
        tool_health = {str(t["name"]).lower(): t for t in diag.tools}
        mem = self.resource_guard.sample_memory()
        tools = self._full_architecture_tools(installed_set, tool_health=tool_health)
        planned_tools = {
            str(step.get("tool") or "").lower()
            for step in self.current_plan
            if str(step.get("status") or "").upper() in ("PLANNED", "ADAPTED")
        }
        completed_tools = {
            str(step.get("tool") or "").lower()
            for step in self.current_plan
            if str(step.get("status") or "").upper() in ("DONE", "ERROR")
        }
        attack_types = build_live_attack_catalog(
            tools_catalog=tools,
            active_tool=self.active_tool,
            planned_tools=planned_tools,
            completed_tools=completed_tools,
        )
        return {
            "core": {
                "orchestrator_model": self.router.get_model_for_role("orchestrator"),
                "utility_model": self.router.get_model_for_role("utility_compactor"),
                "single_model_mode": self.router.single_model_mode,
                "ram_state": mem.state.value,
                "ram_available_gb": mem.available_gb,
                "active_phase": self.active_phase,
                "active_tool": self.active_tool,
                "target": self.last_detected_target,
            },
            "tools": tools,
            "attack_types": attack_types,
            "plan": list(self.current_plan),
        }

    def _build_dynamic_plan(
        self,
        *,
        message: str,
        target: str,
        tool_runs: list[ToolRunRecord],
        seen_calls: set[str],
        available_tools: set[str],
        running_step: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Construct the live chronological plan: completed steps + running step + dynamically adapted upcoming steps."""
        plan: list[dict[str, Any]] = []
        for r in tool_runs:
            plan.append(
                {
                    "step": r.step,
                    "tool": r.tool,
                    "target": r.target,
                    "args": r.args,
                    "status": "ERROR" if (r.exit_code != 0 and r.error_kind) else "DONE",
                    "rationale": r.summary,
                    "duration_s": round(r.duration_s, 1),
                    "ports_found": len(r.discovered_ports),
                    "findings_found": len(r.candidate_findings),
                    "adapted": False,
                }
            )

        next_idx = len(plan) + 1
        if running_step is not None:
            plan.append(
                {
                    "step": running_step["step"],
                    "tool": running_step["tool"],
                    "target": running_step["target"],
                    "args": running_step.get("args", []),
                    "status": "RUNNING",
                    "rationale": running_step.get("rationale", ""),
                    "duration_s": None,
                    "adapted": bool(running_step.get("adapted", False)),
                }
            )
            next_idx = int(running_step["step"]) + 1

        # Preview dynamically adapted upcoming steps based on current discoveries
        preview_seen = set(seen_calls)
        if running_step is not None:
            preview_seen.add(self._call_key(running_step["tool"], running_step["target"], running_step.get("args", [])))

        open_ports = [int(p["port"]) for r in tool_runs for p in r.discovered_ports if "port" in p]
        for _ in range(4):
            nxt = self._deterministic_next_tool(
                message=message,
                target=target,
                tool_runs=tool_runs,
                seen_calls=preview_seen,
                available_tools=available_tools,
            )
            if nxt is None:
                break
            preview_seen.add(self._call_key(nxt["tool"], nxt["target"], nxt["args"]))
            is_adapted = bool(open_ports and nxt["tool"] in ("http_probe", "httpx", "nuclei", "testssl", "netexec"))
            plan.append(
                {
                    "step": next_idx,
                    "tool": nxt["tool"],
                    "target": nxt["target"],
                    "args": nxt["args"],
                    "status": "ADAPTED" if is_adapted else "PLANNED",
                    "rationale": nxt.get("rationale", ""),
                    "duration_s": None,
                    "adapted": is_adapted,
                }
            )
            next_idx += 1

        self.current_plan = plan
        return plan

    @staticmethod
    def _is_pure_info_question(message: str, target: str) -> bool:
        low = message.strip().lower()
        if target:
            return False
        if any(h in low for h in DISCOVERY_HINTS):
            return False
        if any(v in low for v in INVESTIGATION_VERBS):
            return False
        question_starters = (
            "what ", "what's ", "whats ", "why ", "how ", "did ", "does ", "do ", "is ", "are ",
            "was ", "were ", "can ", "could ", "which ", "where ", "who ", "explain ", "tell me ",
            "list ", "show ", "summarize ", "summary ",
        )
        return (
            message.strip().endswith("?")
            or any(h in low for h in INFO_QUESTION_HINTS)
            or low.startswith(question_starters)
        )

    @staticmethod
    def _is_mission_results_question(message: str, *, has_explicit_target: bool = False) -> bool:
        """Detect operator questions asking about findings, report, bounty reward status, or why a run stopped.

        CRITICAL: These MUST be answered directly from mission data with ZERO tool executions
        and ZERO mission re-launches.
        """
        low = (message or "").strip().lower()
        if not low or low.startswith("/"):
            return False
        # Never hijack explicit execution/re-run commands
        action_commands = (
            "start ", "launch ", "execute ", "re-run", "rerun", "run again", "try again",
            "pen-test ", "pentest ", "scan ", "attack ", "exploit ", "hack ", "test ",
            "document this", "create bounty",
        )
        if any(cmd in low for cmd in action_commands):
            return False
        if has_explicit_target:
            return False
        results_keywords = (
            "finding", "findings", "highlighted", "what did you find", "what did it find",
            "what did he find", "did you earn", "did he earn", "did we earn", "earned the bounty",
            "earned the reward", "earn the bounty", "earn the reward", "bounty reward",
            "qualify for", "qualified for", "why did you stop", "why did it stop", "why did he stop",
            "why it stopped", "why he stopped", "last session", "last run", "last mission",
            "report summary", "assessment result", "assessment results", "what tools did",
            "which tools did", "how many checks", "after 60", "60 checks",
        )
        is_question_form = (
            low.endswith("?")
            or any(
                low.startswith(p)
                for p in ("what ", "what's ", "whats ", "which ", "why ", "how ", "did ", "was ", "were ", "is ", "are ", "show ", "list ", "explain ", "tell me ", "summarize ")
            )
            or "what are " in low
            or "if he earned" in low
            or "if you earned" in low
            or "whether " in low
        )
        return is_question_form and any(k in low for k in results_keywords)

    def _answer_mission_results_question(
        self,
        *,
        message: str,
        mission_info: dict[str, Any] | None,
    ) -> ChatTurnResult:
        """Answer operator Q&A about mission findings and bounty reward status directly from state (zero tool calls)."""
        if not mission_info:
            reply = (
                "There is no recorded mission in this session yet. "
                "Once a mission runs, ask me about its findings, tools executed, or bounty reward qualification and I will summarize the exact evidence."
            )
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(reply=reply, intent="question")

        mid = str(mission_info.get("mission_id") or "unknown")
        target = str(mission_info.get("target") or "unknown")
        status = str(mission_info.get("status") or "UNKNOWN")
        bounty_id = str(mission_info.get("bounty_id") or "")
        findings = list(mission_info.get("findings") or [])
        tier_a_cnt = int(mission_info.get("tier_a_count", sum(1 for f in findings if str(f.get("tier") or "").upper() == "TIER_A")))
        tier_b_cnt = int(mission_info.get("tier_b_count", sum(1 for f in findings if str(f.get("tier") or "").upper() == "TIER_B")))
        tries_cnt = int(mission_info.get("tries_count") or 0)
        keep_cnt = int(mission_info.get("keep_count") or 0)
        reports = list(mission_info.get("bounty_reports_created") or [])
        reward_qualified = bool(mission_info.get("bounty_reward_qualified") or reports or tier_a_cnt > 0)
        tools_used = mission_info.get("tools_used") or {}
        report_path = str(mission_info.get("report_md_path") or "")

        lines: list[str] = [
            f"### Mission `{mid}` Summary — `{target}`" + (f" (Bounty **`{bounty_id}`**)" if bounty_id else ""),
            f"- **Status:** `{status}` | **Tries:** `{tries_cnt}` (KEEP: `{keep_cnt}`) | **Verified Findings:** `{len(findings)}` (Tier A PoC: `{tier_a_cnt}`, Tier B Exposure: `{tier_b_cnt}`)",
        ]
        if reward_qualified:
            rep_ids = ", ".join(f"`{r.get('report_id') or r.get('title', 'report')}`" for r in reports[:5] if isinstance(r, dict))
            lines.append(
                f"- **Bounty Reward Status:** **QUALIFYING CANDIDATE(S) FOUND** — `{tier_a_cnt}` Tier A PoC finding(s) and `{len(reports)}` drafted submission report(s)"
                + (f" ({rep_ids})" if rep_ids else "")
                + ". Review & submit them to the bounty program to claim the payout."
            )
        else:
            lines.append(
                "- **Bounty Reward Status:** **NO — bounty reward NOT earned yet.** "
                f"There are `0` Tier A demonstrated-impact PoC findings and `0` qualifying bounty submission reports drafted"
                + (f" (only `{tier_b_cnt}` Tier B structural/exposure signal(s) were logged)." if tier_b_cnt else ".")
            )

        if findings:
            lines.append("")
            lines.append(f"#### Verified Findings Highlighted ({len(findings)})")
            for idx, f in enumerate(findings, 1):
                tier = str(f.get("tier") or "TIER_B")
                sev = str(f.get("severity") or "MEDIUM")
                title = str(f.get("title") or "Untitled finding")
                asset = str(f.get("affected_asset") or target)
                cve = str(f.get("cve_cwe") or "")
                proof = str(f.get("proof_summary") or "").strip()
                cve_bit = f" (`{cve}`)" if cve else ""
                lines.append(f"{idx}. **`[{tier} / {sev}]`** **{title}**{cve_bit}")
                lines.append(f"   - **Asset:** `{asset}`")
                if proof:
                    lines.append(f"   - **Proof:** {proof[:260]}")
        else:
            lines.append("")
            lines.append("No verified findings were recorded in this mission.")

        if isinstance(tools_used, dict) and tools_used:
            top_tools = ", ".join(
                f"`{k}` ({v}x)" for k, v in sorted(tools_used.items(), key=lambda kv: (-int(kv[1]), kv[0]))[:12]
            )
            lines.append("")
            lines.append(f"- **Tools Executed:** {top_tools}")

        tp = mission_info.get("target_profile") or {}
        if isinstance(tp, dict):
            pkgs = tp.get("packages") or []
            cves = tp.get("known_cves") or []
            if pkgs:
                lines.append(f"- **Detected Packages/Versions:** {len(pkgs)} component(s) fingerprinted")
            if cves:
                lines.append(f"- **Known CVEs Matched:** {len(cves)} advisory/CVE(s) mapped")

        if report_path:
            lines.append(f"- **Full Report:** `{report_path}`")
        lines.append("")
        lines.append("_No new scans or actions were triggered — this is a direct read-only summary of the recorded mission. Tell me explicitly if you want to launch a deeper follow-up run._")

        reply = "\n".join(lines)
        self.history.append({"role": "assistant", "content": reply})
        return ChatTurnResult(
            reply=reply,
            intent="question",
            detected_target="",
            should_start_mission=False,
            should_steer_mission=False,
            tool_runs=[],
            metadata={"mission_id": mid, "answered_from_mission_state": True},
        )

    @staticmethod
    def _wants_full_mission(message: str) -> bool:
        low = message.strip().lower()
        return (
            low.startswith("/pen-test-")
            or any(h in low for h in FULL_CAMPAIGN_HINTS)
            or any(h in low for h in DEEP_INVESTIGATION_HINTS)
        )

    @staticmethod
    def _extract_targets_from_bounty_doc(
        bdoc: dict[str, Any],
    ) -> tuple[str, list[str], list[str]]:
        """Extract (primary_target, urls, hosts) from a vault bounty document.

        Normalizes wildcard assets (e.g. `*.komunikator.narodowy.gov.pl`) so the runnable
        primary target is `https://komunikator.narodowy.gov.pl` while preserving the wildcard
        in `hosts` so ScopeGuard authorizes all matching subdomains.
        """
        b_urls: list[str] = []
        b_hosts: list[str] = []
        for item in bdoc.get("in_scope_targets") or []:
            asset = ""
            if isinstance(item, dict):
                asset = str(item.get("asset") or "").strip()
            elif isinstance(item, str):
                asset = item.strip()
            if not asset:
                continue
            if asset.startswith(("http://", "https://")):
                if asset not in b_urls:
                    b_urls.append(asset)
            elif asset.startswith("*."):
                base_dom = asset[2:].strip().rstrip("/")
                if asset not in b_hosts:
                    b_hosts.append(asset)
                if base_dom:
                    if base_dom not in b_hosts:
                        b_hosts.append(base_dom)
                    runnable_url = f"https://{base_dom}"
                    if runnable_url not in b_urls:
                        b_urls.append(runnable_url)
            else:
                if asset not in b_hosts:
                    b_hosts.append(asset)
        if not b_urls and not b_hosts:
            src = str(bdoc.get("source_url") or "").strip()
            if src.startswith(("http://", "https://")) and not is_bounty_portal_url(src):
                b_urls.append(src)
            elif src and not is_bounty_portal_url(src):
                b_hosts.append(src)
        primary = b_urls[0] if b_urls else (b_hosts[0] if b_hosts else "")
        return primary, b_urls, b_hosts

    @staticmethod
    def _is_bounty_update_request(
        message: str,
        resolved_bounty_doc: dict[str, Any] | None,
    ) -> bool:
        """Detect explicit or natural-language requests to update/enrich an existing bounty brief."""
        low = (message or "").strip().lower()
        if not low:
            return False
        if "/update-bounty-document" in low:
            return True
        if low.startswith(("/create-bounty-document", "/add-bounty-account", "/pen-test-", "/interview-operator")):
            return False
        # Pure how-to questions about updating are questions, not edit commands
        if low.startswith(("how do i ", "how can i ", "how to ", "what happens if ")):
            return False

        has_bp_ref = bool(
            resolved_bounty_doc is not None
            or BOUNTY_ID_RE.search(message)
            or any(k in low for k in ("bounty program", "bounty brief", "bounty doc", "bounty description", "program description"))
        )
        if not has_bp_ref:
            return False

        # Direct verb patterns like "update BP-0004 ...", "edit BP-0004 ...", "modify BP-0004 ..."
        if re.search(
            r"(?i)\b(?:update|edit|modify|revise|amend|enrich|append|correct|fix)\s+"
            r"(?:the\s+)?(?:bp-\d+|bounty|program|brief|description|document|scope|rules|guardrails)\b",
            message,
        ):
            return True
        # "add ... in/to BP-0004" or "add information/note/details ..."
        if re.search(
            r"(?i)\b(?:add|put|record|note|include|mention|write|save|document)\b.{0,45}\b(?:in|into|to)\s+(?:the\s+)?(?:bp-\d+|bounty|program|brief|description|document)\b",
            message,
        ):
            return True
        if any(p in low for p in BOUNTY_UPDATE_PHRASES):
            return True
        return False

    @staticmethod
    def _has_explicit_bounty_launch_intent(message: str) -> bool:
        """Return True only when the operator clearly commands executing/hunting/testing a bounty."""
        low = (message or "").strip().lower()
        if not low or any(neg in low for neg in BOUNTY_NEGATION_OR_DEFER_HINTS):
            return False
        if low.startswith(("can you ", "could you ", "how ", "what ", "why ", "does ", "do you ", "is ", "should we ")):
            return False
        explicit_phrases = (
            "earn the bounty",
            "earn the reward",
            "earn reward",
            "win the bounty",
            "win the reward",
            "pursue the ",
            "pursue bp-",
            "hunt the ",
            "hunt bp-",
            "execute the bp-",
            "execute bp-",
            "execute this bounty",
            "run bp-",
            "run the bp-",
            "start bp-",
            "start the bp-",
            "launch bp-",
            "launch the bp-",
            "pen-test bp-",
            "pentest bp-",
            "pen-test the ",
            "pentest the ",
            "go after bp-",
            "go after the ",
            "get the reward",
            "get me the reward",
            "get the financial reward",
            "get me the financial reward",
            "attack bp-",
            "hack bp-",
            "exploit bp-",
            "audit bp-",
            "assess bp-",
        )
        return any(p in low for p in explicit_phrases)

    @staticmethod
    def _is_bounty_doc_request(message: str, urls: list[str], *, has_explicit_bp_id: bool) -> bool:
        """Detect explicit or natural-language requests to document/save a bug bounty program."""
        low = (message or "").strip().lower()
        if "/create-bounty-document" in low:
            return True
        if has_explicit_bp_id or "/update-bounty-document" in low:
            return False
        doc_phrases = (
            "document this bounty",
            "document a bounty",
            "document the bounty",
            "document bounty",
            "create bounty doc",
            "create a bounty doc",
            "create bounty document",
            "create a bounty document",
            "save this bounty",
            "save the bounty",
            "save bounty program",
            "add bounty program",
            "add this bounty",
            "parse this bounty",
            "analyze this bounty program",
            "analyse this bounty program",
            "dokumentuj program",
            "udokumentuj program",
            "zapisz program bounty",
        )
        if any(p in low for p in doc_phrases):
            return True
        # Known bug bounty portal URL (e.g. hack.cert.pl/programs/...) paired with doc/read/save intent
        has_portal_url = any(is_bounty_portal_url(u) for u in urls)
        if has_portal_url:
            doc_verbs = ("document", "save", "create", "brief", "md", "vault", "add ", "parse", "analyze", "analyse", "udokumentuj", "zapisz")
            if any(v in low for v in doc_verbs):
                return True
        return False

    @staticmethod
    def _is_bounty_launch_confirmation(message: str) -> bool:
        """Detect short or natural-language confirmations to start the pending/just-documented bounty."""
        low = (message or "").strip().lower().rstrip(".!?")
        if low in (
            "yes",
            "y",
            "ok",
            "okay",
            "sure",
            "go",
            "start",
            "proceed",
            "yes please",
            "run it",
            "pen-test it",
            "pentest it",
            "do it",
            "launch it",
            "go ahead",
            "let's go",
            "lets go",
        ):
            return True
        natural_launch = (
            "start execution of this bounty",
            "start this bounty",
            "execute this bounty",
            "execute pen-test",
            "execute pentest",
            "execute the pen-test",
            "execute the pentest",
            "run pen-test against it",
            "run pentest against it",
            "pen-test it",
            "pentest it",
            "test this bounty",
            "pursue this bounty",
            "hunt this bounty",
            "get me the financial reward",
            "get the financial reward",
            "get me the reward",
            "get the reward",
            "earn the reward",
            "win the reward",
            "start the assessment",
            "start the mission",
            "launch the mission",
            "launch the pen-test",
        )
        return any(p in low for p in natural_launch)

    def _is_bounty_grounded_in_turn(self, bdoc: dict[str, Any], message: str) -> bool:
        """Hard anti-hijack guard: verify a vault bounty ID is grounded in the current message or session.

        Prevents the LLM router from silently picking an unrelated historical vault bounty
        (e.g. BP-0004) when the operator says "start execution of this bounty program".
        """
        bid = str(bdoc.get("bounty_id") or "").strip().upper()
        if not bid:
            return False
        if self.last_session_bounty_id and bid == self.last_session_bounty_id.upper():
            return True
        if self.pending_bounty_confirmation and bid == str(self.pending_bounty_confirmation.get("bounty_id") or "").upper():
            return True

        low = (message or "").lower()
        norm_words = re.sub(r"[^a-z0-9._-]+", " ", low)
        if bid.lower() in low:
            return True
        for key in ("file_stem", "slug", "program_name", "organization"):
            val = str(bdoc.get(key) or "").strip().lower()
            if val and len(val) >= 4 and val in low:
                return True
        # Check source_url and in_scope_targets hosts/labels
        assets: list[str] = []
        src = str(bdoc.get("source_url") or "").strip().lower()
        if src:
            assets.append(src)
        for item in bdoc.get("in_scope_targets") or []:
            if isinstance(item, dict) and item.get("asset"):
                assets.append(str(item["asset"]).strip().lower())
        for asset in assets:
            host = (urlparse(asset).hostname or asset).lower().lstrip("*.")
            if host and len(host) >= 5 and host in low:
                return True
            for part in host.split("."):
                if len(part) >= 5 and part not in ("www", "app", "api", "com", "net", "org", "io", "pl", "eu", "dev", "gov") and part in norm_words:
                    return True
        return False

    async def _classify_operator_intent(
        self,
        *,
        message: str,
        resolved_bounty_doc: dict[str, Any] | None,
        target: str,
        has_active: bool,
        has_md_attachment: bool,
    ) -> dict[str, Any]:
        """Smart, LLM-first & skill-aware operator intent classifier.

        Avoids hair-trigger assumptions: never launches active scans or missions unless the
        operator clearly intends execution, detects natural-language skill invocations
        (such as `/update-bounty-document`), consults `playbooks/chat-routing.md`, the live
        skill catalog (`skills/*/SKILL.md`), recent conversation history, and the vault index,
        and enforces strict anti-hijack grounding.
        """
        low = message.strip().lower()
        resolved_bid = str((resolved_bounty_doc or {}).get("bounty_id") or "").strip().upper()

        # 1. Truly unmistakable deterministic fast-paths (zero extra LLM latency)
        if "/update-bounty-document" in low:
            return {
                "intent": "update_bounty_document",
                "skill": "update-bounty-document",
                "bounty_id": resolved_bid,
                "target": target,
                "reason": "Explicit /update-bounty-document skill command.",
            }

        if target and (self._wants_full_mission(message) or (has_md_attachment and not has_active)) and not self._is_bounty_update_request(message, resolved_bounty_doc):
            return {
                "intent": "start_bounty_mission",
                "skill": "pen-test-app" if target.startswith(("http://", "https://")) else "pen-test-device",
                "bounty_id": resolved_bid,
                "target": target,
                "reason": "Explicit mission command or attached Markdown brief with target.",
            }

        # Clear natural-language request to edit/update an existing bounty brief (must beat launch heuristics!)
        if self._is_bounty_update_request(message, resolved_bounty_doc):
            return {
                "intent": "update_bounty_document",
                "skill": "update-bounty-document",
                "bounty_id": resolved_bid,
                "target": target,
                "reason": "Operator asked to add/update/edit information in an existing bounty program brief.",
            }

        # Check explicit "list bounties" requests even without a specific bounty ID
        if any(h in low for h in ("what bounties", "list bounties", "show bounties", "which bounties", "what programs", "list programs")):
            return {
                "intent": "inspect_bounty",
                "skill": "",
                "bounty_id": "",
                "target": "",
                "reason": "Operator asked to list stored bounty programs in the vault.",
            }

        if resolved_bounty_doc is not None:
            if self._has_explicit_bounty_launch_intent(message):
                return {
                    "intent": "start_bounty_mission",
                    "skill": "pen-test-app" if target.startswith(("http://", "https://")) else "pen-test-device",
                    "bounty_id": resolved_bid,
                    "target": target,
                    "reason": "Operator explicitly commanded launching/pursuing the resolved vault bounty program.",
                }
            # Direct short summary command like "Summarize BP-0004" or "Show me BP-0004"
            if any(low.startswith(p) for p in ("summarize ", "summary of ", "show me ", "read ", "describe ")) and not any(
                w in low for w in ("update", "add ", "edit ", "change ")
            ):
                return {
                    "intent": "inspect_bounty",
                    "skill": "",
                    "bounty_id": resolved_bid,
                    "target": target,
                    "reason": "Operator asked to summarize/read a resolved vault bounty program.",
                }

        # Direct concrete host/IP investigation with no bounty context (e.g. "Investigate device 192.168.1.50"
        # or "What is running on 192.168.1.20?") -> straight to ReAct investigation loop
        is_direct_host_probe = bool(
            target
            and resolved_bounty_doc is None
            and any(v in low for v in INVESTIGATION_VERBS)
            and not any(neg in low for neg in BOUNTY_NEGATION_OR_DEFER_HINTS)
            and not low.startswith(("can you ", "could you ", "should we ", "how do ", "how does ", "why "))
        )
        if is_direct_host_probe:
            return {
                "intent": "investigate",
                "skill": "",
                "bounty_id": "",
                "target": target,
                "reason": "Direct concrete target investigation command.",
            }

        # 2. LLM-powered smart intent & skill router for all nuanced / natural-language messages
        vault_bounties = (
            self.bounty_library.get_vault_bounty_index()
            if self.bounty_library is not None
            else []
        )
        available_skills = [
            {
                "command": f"/{str(sk.get('dir') or sk.get('name') or '').strip().lstrip('/')}",
                "name": str(sk.get("name") or sk.get("dir") or "").strip(),
                "description": str(sk.get("description") or "").strip()[:260],
            }
            for sk in self.brain.list_skills()[:20]
        ]
        should_ask_llm = bool(
            self.router is not None
            and not any(h in low for h in DISCOVERY_HINTS)
            and (
                resolved_bounty_doc is not None
                or bool(vault_bounties)
                or not self._is_pure_info_question(message, target)
            )
        )
        if should_ask_llm:
            routing_playbook = self.brain.get_playbook("chat-routing", max_chars=2600)
            sys_prompt = (
                "You are the front-door intelligence and skill router for RedLoom.\n"
                "Analyze the operator's message carefully and choose the single best intent from:\n"
                "- `update_bounty_document`: Operator wants to add, edit, append, revise, or remove information "
                "(e.g. login/OTP workflow, notes, scope, rules, objective, account details) in an EXISTING vault bounty brief (`BP-XXXX`).\n"
                "- `create_bounty_document`: Operator wants to create/save a NEW bounty program brief from a URL or pasted policy.\n"
                "- `add_bounty_account`: Operator is specifically supplying test account credentials (`email=... password=... token=...`) to attach to a bounty.\n"
                "- `start_bounty_mission`: Operator CLEARLY wants to start/execute/hunt/pen-test a bounty program RIGHT NOW.\n"
                "- `inspect_bounty`: Operator wants to read, summarize, list, or ask a question about the contents/rules/scope of stored vault bounty brief(s).\n"
                "- `investigate`: Operator clearly wants to actively probe/scan a concrete IP, host, or URL right now.\n"
                "- `discovery`: Operator wants to discover devices on the local LAN/WiFi network.\n"
                "- `steer_mission`: A mission is actively running and the operator is giving mid-run guidance.\n"
                "- `question`: Operator is asking a question, discussing strategy, or asking about RedLoom capabilities, tools, skills, or how something works (DO NOT run active scans!).\n"
                "- `clarify`: The operator's intent is genuinely ambiguous or incomplete — ask a brief, smart clarifying question instead of assuming!\n\n"
                "CRITICAL JUDGMENT RULES:\n"
                "1. NEVER assume the operator wants to launch a scan or pen-test just because they mentioned a bounty ID (`BP-0004`), URL, or security words like 'login', 'inspect', 'endpoints', or 'tier' inside a note/question/update!\n"
                "2. Match against `available_skills` (set `skill` to the matching skill name, e.g. `update-bounty-document`).\n"
                "3. CRITICAL ANTI-HIJACK RULE:\n"
                "   - NEVER guess or pick an unrelated historical bounty from `vault_bounties` when the operator says "
                "'this bounty program' or 'it' without naming that program!\n"
                "   - Only return a non-empty `bounty_id` if (a) the operator explicitly mentioned that program's ID, slug, "
                "name, or domain, OR (b) it matches `session_active_bounty_id` from this conversation.\n"
                "   - If the operator refers to a program discussed in `recent_chat_turns` that is NOT in `vault_bounties`, "
                "return `bounty_id: \"\"`.\n"
                "Return strict JSON matching the schema."
            )
            if routing_playbook:
                sys_prompt += f"\n\nPLAYBOOK:\n{routing_playbook}"
            recent_turns = [
                {"role": h.get("role", ""), "content": str(h.get("content", ""))[:400]}
                for h in self.history[-6:]
            ]
            user_ctx = {
                "operator_message": message[:2000],
                "has_active_mission": has_active,
                "pre_detected_target": target,
                "pre_matched_bounty_id": resolved_bid,
                "session_active_bounty_id": self.last_session_bounty_id,
                "pending_bounty_confirmation": (
                    {
                        "bounty_id": self.pending_bounty_confirmation.get("bounty_id", ""),
                        "program_name": self.pending_bounty_confirmation.get("program_name", ""),
                        "primary_target": self.pending_bounty_confirmation.get("primary_target", ""),
                    }
                    if self.pending_bounty_confirmation
                    else None
                ),
                "available_skills": available_skills,
                "recent_chat_turns": recent_turns,
                "vault_bounties": vault_bounties[:20],
            }
            try:
                resp = await self.router.chat(
                    role="orchestrator",
                    messages=[
                        {"role": "system", "content": sys_prompt},
                        {"role": "user", "content": json.dumps(user_ctx, ensure_ascii=False)},
                    ],
                    temperature=0.0,
                    max_tokens=260,
                    json_schema=INTENT_ROUTING_SCHEMA,
                )
                raw = (resp.content or "").strip()
                parsed: dict[str, Any] | None = resp.parsed_json if isinstance(resp.parsed_json, dict) else None
                if parsed is None:
                    try:
                        parsed = json.loads(raw)
                    except Exception:
                        m = re.search(r"\{.*\}", raw, re.DOTALL)
                        if m:
                            try:
                                parsed = json.loads(m.group(0))
                            except Exception:
                                parsed = None
                valid_intents = set(INTENT_ROUTING_SCHEMA["properties"]["intent"]["enum"])
                if isinstance(parsed, dict) and str(parsed.get("intent") or "") in valid_intents:
                    return {
                        "intent": str(parsed.get("intent")),
                        "skill": str(parsed.get("skill") or "").strip(),
                        "bounty_id": str(parsed.get("bounty_id") or "").strip().upper(),
                        "target": str(parsed.get("target") or "").strip(),
                        "reason": str(parsed.get("reason") or ""),
                    }
            except Exception:
                pass

        # 3. Conservative offline fallback (NEVER blindly launch a mission on ambiguous text!)
        if resolved_bounty_doc is not None:
            if any(h in low for h in BOUNTY_INSPECT_HINTS) or low.endswith("?"):
                return {
                    "intent": "inspect_bounty",
                    "skill": "",
                    "bounty_id": resolved_bid,
                    "target": target,
                    "reason": "Offline fallback: operator asked about a resolved vault bounty program.",
                }
            if self._has_explicit_bounty_launch_intent(message):
                return {
                    "intent": "start_bounty_mission",
                    "skill": "",
                    "bounty_id": resolved_bid,
                    "target": target,
                    "reason": "Offline fallback: explicit launch wording on resolved bounty.",
                }
            return {
                "intent": "clarify",
                "skill": "",
                "bounty_id": resolved_bid,
                "target": target,
                "reason": "Offline fallback: bounty referenced without an unambiguous action command.",
            }
        return {"intent": "default", "skill": "", "bounty_id": "", "target": target, "reason": ""}

    async def _handle_bounty_update(
        self,
        *,
        message: str,
        combined_message: str,
        resolved_bounty_id: str,
        routed_bid: str,
        urls: list[str],
        target: str,
        att_list: list[dict[str, Any]],
    ) -> ChatTurnResult:
        """Execute `/update-bounty-document` (explicit or natural-language) against an existing vault bounty brief."""
        if self.bounty_library is None:
            reply = "Bounty document library is not initialized on this runtime."
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(reply=reply, intent="update_bounty_document")

        bid_m = BOUNTY_ID_RE.search(combined_message)
        pid_m = PROFILE_ID_RE.search(combined_message)
        ident = (
            resolved_bounty_id
            or routed_bid
            or (bid_m.group(1).upper() if bid_m else "")
            or (pid_m.group(1).upper() if pid_m else "")
            or self.last_session_bounty_id
            or (urls[0] if urls else "")
        )
        if not ident:
            index = self.bounty_library.get_vault_bounty_index()
            lines = [
                "**Which bounty program should I update?**",
                "",
                "Please specify the **`BP-XXXX`** ID (for example: `/update-bounty-document BP-0004 ...`).",
            ]
            if index:
                lines.append("")
                lines.append("Stored bounty programs in your vault:")
                for item in index[:10]:
                    lines.append(
                        f"- **`{item['bounty_id']}`** — **{item['program_name']}** (`{item['primary_target'] or 'n/a'}`)"
                    )
            reply = "\n".join(lines)
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(reply=reply, intent="update_bounty_document")

        instructions = re.sub(r"(?i)/update-bounty-document\b", "", combined_message).strip()
        # Strip leading BP-XXXX token only when it is just the command argument prefix
        instructions_clean = re.sub(rf"(?i)^{re.escape(ident)}\b[\s:,-]*", "", instructions).strip() or instructions
        if len(instructions_clean) < 4 and not att_list:
            reply = (
                f"What would you like me to add or change in **`{ident}`**?\n"
                f"Example: `/update-bounty-document {ident} Add that login sends a temporary code to Gmail for the lite account.`"
            )
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(reply=reply, intent="update_bounty_document", metadata={"bounty_id": ident})

        res = await self.bounty_library.update_bounty(
            ident,
            instructions_clean,
            attachments=att_list,
            sync_remote=True,
        )
        if not res.get("ok"):
            reply = f"Could not update bounty program **`{ident}`**: {res.get('error', 'unknown error')}"
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(reply=reply, intent="update_bounty_document", metadata=res)

        b = res["bounty"]
        bid_updated = str(b.get("bounty_id") or ident).upper()
        self.last_session_bounty_id = bid_updated
        changes = [str(c).strip() for c in (res.get("changes") or []) if str(c).strip()]
        assistant_notes = str(res.get("assistant_notes") or "").strip()
        sync_info = res.get("git_sync") or {}
        sync_status = str(sync_info.get("last_sync_status") or "local_only")
        if sync_info.get("ok") and sync_status != "deferred_daily_sync":
            sync_label = "Committed & pushed to private GitHub vault"
        elif sync_status == "deferred_daily_sync":
            sync_label = "Saved locally immediately (UI updated; remote GitHub push batched once daily)"
        else:
            sync_label = "Saved locally immediately (UI updated)"

        # Proactive honest operational note if the update mentions reading an external email inbox / OTP code
        low_inst = instructions_clean.lower()
        mentions_email_otp = any(
            k in low_inst for k in ("gmail", "inbox", "email box", "temp password", "temp code", "otp", "verification code", "magic link")
        )
        if mentions_email_otp and "gmail" not in assistant_notes.lower() and "sessions" not in assistant_notes.lower():
            extra_note = (
                "RedLoom's autonomous scanner does not currently have built-in access to open your Gmail inbox "
                "automatically to read one-time codes. When you're ready to run authenticated tests on this target, "
                "log in once in your browser with that temp code and import the resulting session via the **Sessions** "
                "button in the top bar (or attach a session cookie/JWT) so `browser_crawler`, `js_reverse`, and `auth_fuzz` "
                "can inspect all `lite`-tier endpoints immediately."
            )
            assistant_notes = f"{assistant_notes}\n\n{extra_note}".strip() if assistant_notes else extra_note

        await self._emit(
            "bounty_document_created",
            {
                "bounty_id": bid_updated,
                "slug": b["slug"],
                "program_name": b["program_name"],
                "last_updated": b["last_updated"],
                "updated": True,
            },
        )
        primary_target, _, _ = self._extract_targets_from_bounty_doc(b)
        lines = [
            f"### Updated Bounty Program Brief: **`{bid_updated}`** — {b.get('program_name')}",
            f"- **Skill Used:** `/update-bounty-document`",
            f"- **File:** `bounties/{b.get('file_stem', b.get('slug'))}.md`",
            f"- **Vault Sync:** {sync_label}",
        ]
        if changes:
            lines.append("")
            lines.append("**Changes Applied:**")
            for ch in changes:
                lines.append(f"- {ch}")
        if assistant_notes:
            lines.append("")
            lines.append(f"**Operational Note:** {assistant_notes}")
        lines.append("")
        lines.append(
            f"_No scan or mission was started. Review **`{bid_updated}`** in Workspace -> Bounties, send further updates anytime, "
            f"or tell me explicitly when you want to launch testing on **`{primary_target or target or bid_updated}`**._"
        )
        reply = "\n".join(lines)
        self.history.append({"role": "assistant", "content": reply})
        return ChatTurnResult(
            reply=reply,
            intent="update_bounty_document",
            detected_target=primary_target or target,
            should_start_mission=False,
            metadata={
                "skill": "update-bounty-document",
                "bounty_id": bid_updated,
                "slug": b["slug"],
                "md_path": b.get("md_path"),
                "changes": changes,
            },
        )

    async def _handle_bounty_inspection(
        self,
        *,
        message: str,
        bdoc: dict[str, Any] | None,
    ) -> ChatTurnResult:
        """Answer operator questions about stored vault bounty documents without launching active scans."""
        if bdoc is not None:
            bid = str(bdoc.get("bounty_id") or "").upper()
            primary, b_urls, b_hosts = self._extract_targets_from_bounty_doc(bdoc)
            in_scope = [
                str(x.get("asset", "")).strip()
                for x in (bdoc.get("in_scope_targets") or [])
                if isinstance(x, dict) and str(x.get("asset", "")).strip()
            ]
            if bid:
                self.last_session_bounty_id = bid
            if primary:
                self.pending_bounty_confirmation = {
                    "bounty_id": bid,
                    "slug": bdoc.get("slug", ""),
                    "file_stem": bdoc.get("file_stem", bdoc.get("slug", "")),
                    "program_name": bdoc.get("program_name", ""),
                    "primary_target": primary,
                    "urls": b_urls,
                    "hosts": b_hosts,
                    "in_scope_assets": in_scope[:10],
                    "markdown": str(bdoc.get("markdown") or ""),
                    "md_filename": f"{bdoc.get('file_stem', bdoc.get('slug', 'bounty'))}.md",
                }
            # If the operator asked a specific question about the bounty brief (rather than a generic
            # "summarize BP-XXXX"), use the LLM to answer their exact question directly from the brief!
            low_m = message.strip().lower()
            is_generic_summary = any(
                low_m.startswith(p) for p in ("summarize ", "summary of ", "show me ", "show ", "read ", "describe ")
            ) and not low_m.endswith("?")
            if self.router is not None and not is_generic_summary:
                try:
                    resp = await self.router.chat(
                        role="orchestrator",
                        messages=[
                            {
                                "role": "system",
                                "content": (
                                    "You are RedLoom. Answer the operator's specific question about this stored bug bounty "
                                    "program brief accurately, concisely, and in clean Markdown using ONLY the brief below. "
                                    "Never launch scans or dump the entire file blindly; directly answer what was asked. "
                                    "If the operator wants to modify the brief, mention `/update-bounty-document`."
                                ),
                            },
                            {
                                "role": "user",
                                "content": (
                                    f"OPERATOR QUESTION: {message[:1500]}\n\n"
                                    f"BOUNTY BRIEF ({bid}):\n{str(bdoc.get('markdown') or '')[:10000]}"
                                ),
                            },
                        ],
                        temperature=0.15,
                        max_tokens=800,
                    )
                    llm_ans = (resp.content or "").strip()
                    if llm_ans and not self.router.is_refusal(llm_ans):
                        self.history.append({"role": "assistant", "content": llm_ans})
                        return ChatTurnResult(
                            reply=llm_ans,
                            intent="inspect_bounty",
                            detected_target=primary,
                            metadata={"bounty_id": bid, "slug": bdoc.get("slug", ""), "llm_answered": True},
                        )
                except Exception:
                    pass

            obj = str(bdoc.get("operator_objective") or "").strip()
            accts = bdoc.get("test_accounts") or []
            notes = [str(n).strip() for n in (bdoc.get("testing_notes") or []) if str(n).strip()]
            acct_str = ", ".join(
                f"`{a.get('email') or a.get('username')}` ({a.get('role', 'standard')})"
                for a in accts
                if isinstance(a, dict)
            ) or "None yet"
            notes_block = ""
            if notes:
                notes_block = "- **Operational & Auth Notes:**\n" + "\n".join(f"  - {n}" for n in notes[:4]) + "\n"
            reply = (
                f"### Vault Bounty Brief: **`{bid}`** — {bdoc.get('program_name')}\n"
                f"- **File:** `bounties/{bdoc.get('file_stem', bdoc.get('slug'))}.md`\n"
                f"- **In-Scope Target(s):** {', '.join(f'`{a}`' for a in in_scope[:5]) or f'`{primary}`'}\n"
                + (f"- **Primary Reward Objective:** {obj}\n" if obj else "")
                + f"- **Reward Summary:** `{bdoc.get('reward_summary', 'See document')}`\n"
                f"- **Recommended Offensive Mode:** `{bdoc.get('recommended_offensive_mode', 'posture')}`\n"
                f"- **Test Accounts ({len(accts)}):** {acct_str}\n"
                f"{notes_block}"
                f"- **Qualifying Entries:** {len(bdoc.get('qualifying_findings') or [])} | **Guardrails:** {len(bdoc.get('must_not_do') or [])}\n\n"
                + (
                    f"Reply **`yes`** (or say *\"Earn the bounty reward for {bid}\"*) to launch the full structured pen-test on **`{primary}`**, "
                    f"or use `/update-bounty-document {bid} ...` to edit this brief."
                    if primary
                    else ""
                )
            )
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(
                reply=reply,
                intent="inspect_bounty",
                detected_target=primary,
                metadata={"bounty_id": bid, "slug": bdoc.get("slug", "")},
            )

        # List all vault bounties
        index = self.bounty_library.get_vault_bounty_index() if self.bounty_library is not None else []
        if not index:
            reply = (
                "No bounty program documents are stored in the vault yet. "
                "Use `/create-bounty-document <url>` to document a program."
            )
        else:
            lines = [f"### Stored Bug Bounty Programs in Vault ({len(index)})", ""]
            for item in index:
                obj_bit = f" — *{item['operator_objective'][:110]}*" if item.get("operator_objective") else ""
                lines.append(
                    f"- **`{item['bounty_id']}`** (`{item['file_stem']}`) — **{item['program_name']}** "
                    f"| Target: `{item['primary_target'] or 'n/a'}` | Accounts: {item['test_accounts_count']}{obj_bit}"
                )
            lines.append("")
            lines.append("Tell me e.g. *\"Earn the bounty reward described here: BP-0004-dashboard-itc\"* to launch a full mission on any program.")
            reply = "\n".join(lines)
        self.history.append({"role": "assistant", "content": reply})
        return ChatTurnResult(reply=reply, intent="inspect_bounty")

    def _build_ephemeral_scope_guard(
        self,
        *,
        primary_target: str,
        cidrs: list[str],
        hosts: list[str],
        urls: list[str],
        extra_allowlist: list[str],
        local_subnets: list[str],
    ) -> ScopeGuard:
        all_cidrs = list(dict.fromkeys([c for c in (cidrs + local_subnets) if c]))
        all_hosts = list(dict.fromkeys([h for h in hosts if h]))
        all_urls = list(dict.fromkeys([u for u in urls if u]))
        for item in extra_allowlist:
            item = item.strip()
            if not item:
                continue
            if item.startswith(("http://", "https://")):
                if item not in all_urls:
                    all_urls.append(item)
            elif "/" in item:
                try:
                    ipaddress.ip_network(item, strict=False)
                    if item not in all_cidrs:
                        all_cidrs.append(item)
                except ValueError:
                    if item not in all_hosts:
                        all_hosts.append(item)
            elif item not in all_hosts:
                all_hosts.append(item)
        if primary_target:
            if primary_target.startswith(("http://", "https://")):
                if primary_target not in all_urls:
                    all_urls.append(primary_target)
            elif "/" in primary_target:
                try:
                    ipaddress.ip_network(primary_target, strict=False)
                    if primary_target not in all_cidrs:
                        all_cidrs.append(primary_target)
                except ValueError:
                    if primary_target not in all_hosts:
                        all_hosts.append(primary_target)
            elif primary_target not in all_hosts:
                all_hosts.append(primary_target)

        # Include any recently discovered LAN device IPs so follow-up references work cleanly
        for d in self.last_discovered_devices:
            ip = d.get("ip", "")
            if ip and ip not in all_hosts:
                all_hosts.append(ip)

        # Each operator chat turn is itself a written authorization record (chat_audit.jsonl),
        # so chat-driven offensive actions carry a valid ref for the ScopeGuard policy.
        allowlist = Allowlist(
            mission_id=f"chat-{uuid.uuid4().hex[:8]}",
            owner_type="own_environment",
            offensive_mode=self.offensive_mode,
            written_authorization_ref="operator-chat-turn",
            non_destructive_only=self.offensive_mode != "full-spectrum",
            allow_destructive=self.offensive_mode == "full-spectrum",
            allow_intrusive=True,
            cidrs=all_cidrs,
            hosts=all_hosts,
            urls=all_urls,
            max_rps=self.config.runner.default_rate_limit_rps,
        )
        audit_path = self.tools_root / "logs" / "chat_audit.jsonl"
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        return ScopeGuard(allowlist, AuditLogger(audit_path), event_logger=self.event_logger)

    async def _run_lan_discovery(self) -> tuple[ToolRunRecord, str, list[str]]:
        """Discover devices on the current LAN/WiFi network using ARP cache + fast nmap -sn."""
        t0 = time.monotonic()
        net = inspect_local_network()
        subnets = net.get("local_subnets") or []
        primary_subnet = subnets[0] if subnets else ""
        neighbors = list(net.get("neighbors") or [])

        nmap_hosts: list[dict[str, str]] = []
        raw_nmap = ""
        if primary_subnet:
            nmap_bin = shutil.which("nmap")
            kali_run = self.tools_root / "bin" / "kali-run"
            cmd: list[str] | None = None
            if nmap_bin:
                cmd = [nmap_bin, "-sn", "-T4", "--max-retries", "1", primary_subnet]
            elif kali_run.exists():
                cmd = [str(kali_run), "nmap", "-sn", "-T4", "--max-retries", "1", primary_subnet]
            if cmd:
                try:
                    proc = await asyncio.create_subprocess_exec(
                        *cmd,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=25.0)
                    raw_nmap = out_b.decode("utf-8", errors="replace")
                    cur_ip = ""
                    cur_name = ""
                    for line in raw_nmap.splitlines():
                        m_host = re.search(
                            r"Nmap scan report for\s+(?:([^\s(]+)\s+\()?((?:\d{1,3}\.){3}\d{1,3})\)?",
                            line,
                        )
                        if m_host:
                            if cur_ip:
                                nmap_hosts.append({"ip": cur_ip, "hostname": cur_name, "mac": ""})
                            cur_name = (m_host.group(1) or "").strip()
                            cur_ip = m_host.group(2)
                        elif "MAC Address:" in line and cur_ip:
                            mac_part = line.split("MAC Address:", 1)[1].strip()
                            nmap_hosts.append({"ip": cur_ip, "hostname": cur_name, "mac": mac_part})
                            cur_ip = ""
                            cur_name = ""
                    if cur_ip:
                        nmap_hosts.append({"ip": cur_ip, "hostname": cur_name, "mac": ""})
                except Exception:
                    pass

        by_ip: dict[str, dict[str, str]] = {}
        for n in neighbors:
            by_ip[n["ip"]] = {
                "ip": n["ip"],
                "hostname": "",
                "mac": n.get("mac", ""),
                "state": n.get("state", ""),
            }
        for h in nmap_hosts:
            existing = by_ip.get(h["ip"], {"ip": h["ip"], "hostname": "", "mac": "", "state": "UP"})
            if h.get("hostname"):
                existing["hostname"] = h["hostname"]
            if h.get("mac"):
                existing["mac"] = h["mac"]
            existing["state"] = "UP"
            by_ip[h["ip"]] = existing

        sorted_devices = [
            by_ip[ip] for ip in sorted(by_ip.keys(), key=lambda x: tuple(int(p) for p in x.split(".")))
        ]
        self.last_discovered_devices = sorted_devices
        self.dossier.record_lan_devices(
            sorted_devices,
            subnet=primary_subnet,
            wifi_ssid=str(net.get("wifi_ssid") or ""),
        )

        lines = [
            f"WiFi SSID: {net.get('wifi_ssid') or 'Not detected / Wired LAN'}",
            f"Local Subnet(s): {', '.join(subnets) or 'None detected'}",
            f"Devices Found ({len(sorted_devices)}):",
        ]
        for d in sorted_devices:
            host_str = f" ({d['hostname']})" if d.get("hostname") else ""
            mac_str = f" — MAC: {d['mac']}" if d.get("mac") else ""
            lines.append(f"  - {d['ip']}{host_str}{mac_str} [{d.get('state', 'UP')}]")

        dur = time.monotonic() - t0
        rec = ToolRunRecord(
            step=0,
            tool="lan_discovery",
            target=primary_subnet or "local-lan",
            args=[],
            exit_code=0,
            duration_s=dur,
            summary=f"lan_discovery found {len(sorted_devices)} device(s) on {', '.join(subnets) or 'local LAN'} in {dur:.1f}s.",
            stdout_excerpt="\n".join(lines)[:2500],
        )
        return rec, primary_subnet, subnets

    async def _run_device_identity(self, target: str) -> ToolRunRecord:
        """Passive LAN device fingerprinting: ARP MAC/interface, reverse DNS, mDNS/avahi, ping TTL."""
        t0 = time.monotonic()
        host = ScopeGuard._extract_host(target)
        lines: list[str] = [f"Target host: {host}"]

        # 1. Reverse DNS PTR
        try:
            ptr = await asyncio.wait_for(asyncio.to_thread(socket.gethostbyaddr, host), timeout=3.0)
            lines.append(f"Reverse DNS (PTR): {ptr[0]} (aliases: {', '.join(ptr[1]) or 'none'})")
        except Exception:
            lines.append("Reverse DNS (PTR): not resolved")

        # 2. ARP / neighbor table
        net = inspect_local_network()
        arp_match = next((n for n in net.get("neighbors", []) if n.get("ip") == host), None)
        if arp_match:
            lines.append(
                f"ARP Neighbor: MAC={arp_match.get('mac')} iface={arp_match.get('interface')} state={arp_match.get('state')}"
            )
        else:
            lines.append("ARP Neighbor: not currently in kernel cache")

        # 3. mDNS / Avahi resolution (common for Apple, IoT, printers, Linux devices)
        if shutil.which("avahi-resolve"):
            try:
                proc = await asyncio.create_subprocess_exec(
                    "avahi-resolve", "-a", host,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=4.0)
                avahi_out = out_b.decode("utf-8", errors="replace").strip()
                if avahi_out:
                    lines.append(f"mDNS (avahi-resolve): {avahi_out}")
            except Exception:
                pass

        # 4. Single ICMP ping for reachability & TTL OS hint
        if shutil.which("ping"):
            try:
                proc = await asyncio.create_subprocess_exec(
                    "ping", "-c", "1", "-W", "2", host,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=4.0)
                pout = out_b.decode("utf-8", errors="replace")
                m_ttl = re.search(r"ttl=(\d+)\s+time=([\d.]+\s*ms)", pout, re.IGNORECASE)
                if m_ttl:
                    ttl = int(m_ttl.group(1))
                    os_hint = "Linux/Android/IoT/macOS" if ttl <= 64 else ("Windows" if ttl <= 128 else "Network Appliance/Router")
                    lines.append(f"ICMP Ping: reachable (ttl={ttl} -> likely {os_hint}, rtt={m_ttl.group(2)})")
                else:
                    lines.append("ICMP Ping: no reply (host may block ICMP; use nmap -Pn)")
            except Exception:
                pass

        dur = time.monotonic() - t0
        return ToolRunRecord(
            step=0,
            tool="device_identity",
            target=host,
            args=[],
            exit_code=0,
            duration_s=dur,
            summary=f"device_identity completed for {host} in {dur:.1f}s.",
            stdout_excerpt="\n".join(lines),
        )

    async def _execute_tool(
        self,
        *,
        step: int,
        tool: str,
        target: str,
        args: list[str],
        scope_guard: ScopeGuard,
    ) -> ToolRunRecord:
        """Execute one tool (built-in or registered adapter) with ScopeGuard & ResourceGuard enforcement."""
        tool_low = tool.strip().lower()

        # Built-in passive tools
        if tool_low == "lan_discovery":
            rec, subnet, _ = await self._run_lan_discovery()
            rec.step = step
            if subnet and not self.last_detected_target:
                self.last_detected_target = subnet
            return rec

        if tool_low == "device_identity":
            rec = await self._run_device_identity(target)
            rec.step = step
            return rec

        # ResourceGuard check
        can_run, ram_reason = self.resource_guard.can_launch_tool(tool_low)
        if not can_run:
            return ToolRunRecord(
                step=step,
                tool=tool_low,
                target=target,
                args=args,
                exit_code=125,
                duration_s=0.0,
                summary=f"Deferred {tool_low}: {ram_reason}",
                error_kind="RAM_DEFERRED",
            )

        # ScopeGuard check
        adapter = self.adapters.get(tool_low)
        try:
            scope_guard.authorize(
                tool=adapter.name,
                target=target,
                args=args,
                intrusive=(adapter.default_risk == RiskLevel.INTRUSIVE),
            )
        except ScopeViolationError as exc:
            return ToolRunRecord(
                step=step,
                tool=adapter.name,
                target=target,
                args=args,
                exit_code=126,
                duration_s=0.0,
                summary=f"ScopeGuard blocked {adapter.name} against {target}: {exc}",
                stderr_excerpt=str(exc),
                error_kind="SCOPE_BLOCKED",
            )

        timeout_s = min(90.0, float(self.config.runner.quick_timeout_s))
        t0 = time.monotonic()

        if self.custom_executor is not None:
            rc, stdout, stderr, timed_out = await self.custom_executor(adapter, target, args, timeout_s)
        else:
            env_overrides = {
                "KALI_MEM_LIMIT": self.config.runner.docker_mem_limit,
                "KALI_PIDS_LIMIT": str(self.config.runner.docker_pids_limit),
            }
            cmd, env = adapter.build_command(
                target,
                args,
                tools_root=self.tools_root,
                env_overrides=env_overrides,
            )
            child_id = f"chat-{uuid.uuid4().hex[:8]}"
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=env,
                )
            except FileNotFoundError as exc:
                return ToolRunRecord(
                    step=step,
                    tool=adapter.name,
                    target=target,
                    args=args,
                    exit_code=127,
                    duration_s=time.monotonic() - t0,
                    summary=f"Tool binary not found for {adapter.name}: {cmd[0]}",
                    stderr_excerpt=str(exc),
                    error_kind="TOOL_MISSING",
                )

            self.resource_guard.register_child(child_id, adapter.name, pid=proc.pid, estimated_rss_mb=200.0)
            timed_out = False
            try:
                stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
                rc = int(proc.returncode or 0)
                stdout = stdout_b.decode("utf-8", errors="replace")
                stderr = stderr_b.decode("utf-8", errors="replace")
            except asyncio.TimeoutError:
                timed_out = True
                rc = 124
                try:
                    proc.terminate()
                    await asyncio.wait_for(proc.wait(), timeout=3.0)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                stdout = ""
                stderr = f"{adapter.name} timed out after {timeout_s:.0f}s"
            finally:
                self.resource_guard.unregister_child(child_id)

        dur = time.monotonic() - t0
        parsed: StructuredToolResult = adapter.parse_output(
            target=target,
            args=args,
            exit_code=rc,
            duration_s=dur,
            stdout=stdout,
            stderr=stderr,
            timed_out=timed_out,
        )
        discovered_ports: list[dict[str, Any]] = []
        for asset in parsed.discovered_assets:
            for p in asset.get("ports", []):
                if isinstance(p, dict):
                    discovered_ports.append(p)

        return ToolRunRecord(
            step=step,
            tool=adapter.name,
            target=target,
            args=args,
            exit_code=rc,
            duration_s=dur,
            summary=parsed.summary_text,
            stdout_excerpt=stdout.strip()[:2500],
            stderr_excerpt=stderr.strip()[:600],
            discovered_ports=discovered_ports,
            discovered_endpoints=list(parsed.discovered_endpoints[:30]),
            candidate_findings=list(parsed.candidate_findings[:20]),
            error_kind=parsed.error_kind,
        )

    @staticmethod
    def _call_key(tool: str, target: str, args: list[str]) -> str:
        return json.dumps(
            {"tool": tool.strip().lower(), "target": target.strip().lower(), "args": [a.strip() for a in args]},
            sort_keys=True,
        )

    def _deterministic_next_tool(
        self,
        *,
        message: str,
        target: str,
        tool_runs: list[ToolRunRecord],
        seen_calls: set[str],
        available_tools: set[str],
    ) -> dict[str, Any] | None:
        """Select the next logical tool when the LLM is unavailable or tries to skip tool execution."""
        low = message.strip().lower()

        # 1. LAN discovery request with no specific host yet
        if any(h in low for h in DISCOVERY_HINTS) and not target:
            key = self._call_key("lan_discovery", "local-lan", [])
            if key not in seen_calls:
                return {
                    "action": "call_tool",
                    "thought": "Operator asked to discover devices on the local network. Running lan_discovery first.",
                    "tool": "lan_discovery",
                    "target": "local-lan",
                    "args": [],
                    "rationale": "Enumerate active LAN/WiFi devices via ARP cache and ping sweep.",
                }
            return None

        if not target:
            return None

        is_url = target.startswith(("http://", "https://"))
        host_only = ScopeGuard._extract_host(target)

        # Collect open ports discovered by earlier nmap runs
        open_ports: list[int] = []
        for r in tool_runs:
            for p in r.discovered_ports:
                if "port" in p:
                    open_ports.append(int(p["port"]))

        candidates: list[tuple[str, str, list[str], str]] = []
        if is_url:
            candidates.append(("http_probe", target, ["--mode", "recon"], "Fingerprint HTTP headers, routes, and status codes."))
            if "httpx" in available_tools:
                candidates.append(("httpx", target, ["-title", "-tech-detect", "-status-code", "-server", "-silent"], "Detect web technologies and server banners."))
            if "nuclei" in available_tools:
                candidates.append(("nuclei", target, ["-tags", "misconfiguration,exposure,cve", "-jsonl", "-silent"], "Check for known CVEs and web misconfigurations."))
            if target.startswith("https://") and "testssl" in available_tools:
                candidates.append(("testssl", target, ["--fast", "--protocols"], "Audit TLS protocol and certificate posture."))
        else:
            # IP / LAN device / hostname multi-tool investigation chain
            candidates.append(("device_identity", host_only, [], "Gather passive ARP MAC, reverse DNS, mDNS, and ICMP TTL OS hints."))
            if "nmap" in available_tools:
                candidates.append(
                    ("nmap", host_only, ["-sV", "-sC", "-Pn", "-T4", "--top-ports", "1000"], "Scan top 1000 TCP ports with service/version & default NSE scripts.")
                )

            # Adaptive pivoting immediately on discovered open ports!
            unique_ports = sorted(set(open_ports))
            for port in unique_ports:
                if port in HTTP_PORTS:
                    scheme = "https" if port in TLS_PORTS else "http"
                    url = f"{scheme}://{host_only}" if port in (80, 443) else f"{scheme}://{host_only}:{port}"
                    candidates.append(("http_probe", url, ["--mode", "recon"], f"Probe discovered web service on {url}."))
                    if "nuclei" in available_tools:
                        candidates.append(("nuclei", url, ["-tags", "misconfiguration,exposure,router,iot,default-login,cve", "-jsonl", "-silent"], f"Scan discovered web/IoT interface {url} for known CVEs and exposures."))
                    if port in TLS_PORTS and "testssl" in available_tools:
                        candidates.append(("testssl", f"{host_only}:{port}", ["--fast", "--protocols"], f"Audit TLS posture on {host_only}:{port}."))
                elif port == 22:
                    if "nuclei" in available_tools:
                        candidates.append(("nuclei", f"{host_only}:22", ["-tags", "network,ssh,cve,misconfig", "-jsonl", "-silent"], "Run Nuclei network/SSH CVE & misconfiguration templates against port 22."))
                    if "netexec" in available_tools:
                        candidates.append(("netexec", host_only, ["ssh"], "Enumerate SSH service banner and authentication posture via NetExec."))
                elif port in SMB_PORTS:
                    if "netexec" in available_tools:
                        candidates.append(("netexec", host_only, ["smb", "-u", "", "-p", "", "--shares"], "Enumerate SMB signing posture and anonymous shares via NetExec."))
                    if "smbmap" in available_tools:
                        candidates.append(("smbmap", host_only, ["-H", host_only], "Check SMB share permissions with smbmap."))
                elif port == 21 and "netexec" in available_tools:
                    candidates.append(("netexec", host_only, ["ftp"], "Enumerate FTP banner and anonymous access via NetExec."))
                elif port == 3389 and "netexec" in available_tools:
                    candidates.append(("netexec", host_only, ["rdp"], "Enumerate RDP security posture via NetExec."))
                elif port in (5985, 5986) and "netexec" in available_tools:
                    candidates.append(("netexec", host_only, ["winrm"], "Enumerate WinRM service posture via NetExec."))
                elif "nuclei" in available_tools:
                    candidates.append(("nuclei", f"{host_only}:{port}", ["-tags", "network,cve,exposure", "-jsonl", "-silent"], f"Run Nuclei network templates against discovered port {port}."))

            # Secondary breadth: multi-port web discovery, targeted UDP LAN/IoT scan, and targeted NSE vuln/banner scripts
            if "httpx" in available_tools:
                candidates.append(
                    (
                        "httpx",
                        host_only,
                        ["-p", "80,443,8000,8080,8443,3000,5000,8888,9000,9090", "-title", "-tech-detect", "-status-code", "-server", "-silent"],
                        "Probe common HTTP/HTTPS admin & service ports on target host.",
                    )
                )
            if "nmap" in available_tools:
                candidates.append(
                    (
                        "nmap",
                        host_only,
                        ["-sU", "-Pn", "-T4", "--max-retries", "1", "-p", "53,67,68,69,123,137,161,500,1900,5353"],
                        "Scan key LAN/IoT UDP services (DNS, DHCP, NTP, NetBIOS, SNMP, UPnP, mDNS).",
                    )
                )
                if unique_ports:
                    port_csv = ",".join(str(p) for p in unique_ports[:25])
                    candidates.append(
                        (
                            "nmap",
                            host_only,
                            ["-p", port_csv, "-sV", "--script", "vuln,banner,auth", "-Pn"],
                            f"Run targeted NSE vuln/banner/auth scripts against discovered open port(s): {port_csv}.",
                        )
                    )

        for tool, tgt, args, rationale in candidates:
            if self._call_key(tool, tgt, args) not in seen_calls:
                return {
                    "action": "call_tool",
                    "thought": rationale,
                    "tool": tool,
                    "target": tgt,
                    "args": args,
                    "rationale": rationale,
                }
        return None

    async def _plan_next_step(
        self,
        *,
        message: str,
        target: str,
        ctx: dict[str, Any],
        tool_catalog: list[dict[str, Any]],
        tool_runs: list[ToolRunRecord],
        step: int,
    ) -> dict[str, Any] | None:
        """Ask the local orchestrator LLM to think and choose the next tool or final_answer."""
        observations = [
            {
                "step": r.step,
                "tool": r.tool,
                "target": r.target,
                "args": r.args,
                "exit_code": r.exit_code,
                "summary": r.summary,
                "discovered_ports": r.discovered_ports,
                "discovered_endpoints": r.discovered_endpoints[:10],
                "candidate_findings": r.candidate_findings[:10],
                "stdout_excerpt": r.stdout_excerpt[:1200],
                "stderr_excerpt": r.stderr_excerpt[:400],
                "error_kind": r.error_kind,
            }
            for r in tool_runs
        ]
        sys_prompt = (
            "You are RedLoom, an active, methodical local penetration testing and security assessment agent.\n"
            "CRITICAL RULES:\n"
            "1. NEVER answer with a generic textbook explanation when you have tools that can inspect or test the target!\n"
            "2. NEVER refuse or avoid an offensive tool (scan, fuzz, brute-force, exploit, credential test) because it is "
            "'aggressive', 'intrusive', or aimed at a third-party application/device: the operator pre-authorized offensive "
            f"testing. Current offensive_mode='{self.offensive_mode}'. The ScopeGuard is the only boundary: stay on "
            "allowlisted targets and follow its denial reasons — do not self-censor tool choice.\n"
            "3. Use ALL relevant tools accessible on this host — AVAILABLE_TOOLS lists every installed, callable tool "
            "(curated and auto-discovered). Prefer specialized tools for the target type: Bluetooth (bluetoothctl, hcitool, "
            "spooftooph), Android (adb, scrcpy), USB/firmware (lsusb, binwalk), IoT (mosquitto_sub/pub, snmpwalk, ipmitool), "
            "web/API (sqlmap, ffuf, nuclei, dalfox, jwt_tool, schemathesis), LAN (netexec, smbmap, responder), creds (hydra, hashcat).\n"
            "4. DIVERSIFY across all relevant installed open-source tools in AVAILABLE_TOOLS — do NOT just run repeated nmap scans! "
            "For a LAN device/IP, combine: device_identity (ARP/DNS/mDNS/TTL), nmap (fast TCP top-1000 + targeted UDP 53,67,68,69,123,137,161,500,1900,5353 + targeted NSE vuln/banner on open ports), "
            "httpx (multi-port web discovery), nuclei (network/SSH/HTTP/IoT CVE & misconfig templates), netexec (ssh/smb/ftp/rdp/winrm — note: NEVER pass --no-pass to netexec ssh), smbmap, testssl, and http_probe.\n"
            "5. NEVER combine nmap -p- with -sU or --top-ports (they conflict or timeout). Prefer targeted port lists or --top-ports 1000 with -T4.\n"
            "6. Adapt iteratively to previous tool outputs and stderr_excerpt: if a tool fails with SYNTAX_ERR, fix the flags or pivot to another tool.\n"
            "7. Never repeat an identical (tool, target, args) call that already ran in OBSERVATIONS.\n"
            "8. Choose action='final_answer' ONLY when you have thoroughly assessed the target across multiple relevant tools and include a detailed, evidence-backed final_report.\n"
            "9. Output STRICT JSON matching the AgentStep schema.\n\n"
            + self.brain.compose_strategy_prompt(
                playbooks=("bounty-strategy", "tool-selection", "finding-chaining"),
                max_chars=3000,
            )
        )
        live_catalog_md = format_tool_catalog_for_prompt(
            self.adapters,
            target_kind="url" if (target or self.last_detected_target).startswith(("http://", "https://")) else "host",
            check_availability=self.custom_executor is None,
            max_tools=40,
        )
        user_payload = {
            "operator_request": message,
            "detected_target": target or self.last_detected_target,
            "step": step,
            "max_steps": self.max_iterations,
            "available_tools": tool_catalog,
            "live_tool_and_harness_catalog": live_catalog_md,
            "observations_so_far": observations,
            "host_summary": {
                "os": ctx["host"]["os"],
                "ram_state": ctx["host"]["ram"]["state"],
                "ram_available_gb": ctx["host"]["ram"]["available_gb"],
                "network": ctx["network"],
                "last_discovered_devices": self.last_discovered_devices[:15],
            },
        }
        try:
            resp = await self.router.chat(
                role="orchestrator",
                messages=[
                    {"role": "system", "content": sys_prompt},
                    *self.history[-4:],
                    {"role": "user", "content": json.dumps(user_payload, indent=2)},
                ],
                json_schema=AGENT_ACTION_SCHEMA,
                temperature=0.15,
                max_tokens=1024,
            )
            if resp.parsed_json and isinstance(resp.parsed_json, dict):
                return dict(resp.parsed_json)
        except Exception:
            pass
        return None

    async def _synthesize_final_report(
        self,
        *,
        message: str,
        target: str,
        tool_runs: list[ToolRunRecord],
    ) -> str:
        """Synthesize all real tool outputs into a clear, structured operator report."""
        deterministic = self._deterministic_investigation_report(target, tool_runs)
        if not tool_runs:
            return deterministic

        try:
            obs_summary = [r.to_dict() for r in tool_runs]
            resp = await self.router.chat(
                role="orchestrator",
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are RedLoom. Synthesize the real tool execution results below into a crisp, "
                            "actionable security assessment report for the operator. Include:\n"
                            "1. Target Overview (IP/URL, hostname, MAC/OS hints from evidence)\n"
                            "2. Tools Executed & Key Outputs\n"
                            "3. Open Ports, Services & Endpoints Discovered\n"
                            "4. Security Findings & Observations (only cite what tools actually observed!)\n"
                            "5. Concrete Recommended Next Steps\n"
                            "Never invent ports, CVEs, or tool outputs that are not in the evidence."
                        ),
                    },
                    {
                        "role": "user",
                        "content": f"Operator request: {message}\nTarget: {target}\n\nTOOL EVIDENCE:\n{json.dumps(obs_summary, indent=2)[:12000]}",
                    },
                ],
                temperature=0.2,
                max_tokens=1200,
            )
            text = (resp.content or "").strip()
            if text and not self.router.is_refusal(text):
                return text
        except Exception:
            pass
        return deterministic

    @staticmethod
    def _deterministic_investigation_report(target: str, tool_runs: list[ToolRunRecord]) -> str:
        if not tool_runs:
            return f"No tools were executed for target `{target or 'unspecified'}`."

        all_ports: list[dict[str, Any]] = []
        all_findings: list[dict[str, Any]] = []
        for r in tool_runs:
            all_ports.extend(r.discovered_ports)
            all_findings.extend(r.candidate_findings)

        lines = [f"### Assessment Report — `{target or tool_runs[0].target}`"]
        lines.append(f"\n**Tools Executed ({len(tool_runs)}):**")
        for r in tool_runs:
            status = "OK" if r.exit_code == 0 else f"rc={r.exit_code}"
            lines.append(f"- Step {r.step}: `{r.tool}` on `{r.target}` ({r.duration_s:.1f}s, {status}) — {r.summary}")

        if all_ports:
            lines.append("\n**Discovered Open Ports & Services:**")
            seen_p: set[tuple[int, str]] = set()
            for p in all_ports:
                key = (int(p.get("port", 0)), str(p.get("proto", "tcp")))
                if key in seen_p:
                    continue
                seen_p.add(key)
                lines.append(f"- `{p.get('port')}/{p.get('proto', 'tcp')}` — {p.get('service', 'unknown')} {p.get('version', '')}".rstrip())

        if all_findings:
            lines.append(f"\n**Security Findings & Observations ({len(all_findings)}):**")
            for f in all_findings:
                lines.append(f"- **[{f.get('severity', 'INFO')}]** {f.get('title', 'Finding')} — {f.get('proof_summary', '')}")
        else:
            lines.append("\n**Security Findings:** No automated high-confidence vulnerabilities flagged across the executed checks.")

        # Include brief excerpt of passive identity / discovery output if present
        for r in tool_runs:
            if r.tool in ("lan_discovery", "device_identity") and r.stdout_excerpt:
                lines.append(f"\n**{r.tool} Details:**\n{r.stdout_excerpt[:1200]}")

        return "\n".join(lines)

    async def _build_mission_intake_ledger(
        self,
        *,
        message: str,
        combined_message: str,
        target: str,
        bounty_doc: dict[str, Any] | None,
        has_md_attachment: bool,
        force_interview: bool = False,
    ) -> dict[str, Any]:
        """Build a structured Socratic Interview Ledger (`REQ-*`, `CON-*`, `ASM-*`, `OQ-*`).

        Adapted from `hansonkim/agent-skills` (`requirements-interview` + `pr-understanding-question`):
        - Runs at the start of any new engagement — even in `autonomous` mode.
        - Prioritizes blocking open questions (`OQ-*`) by impact and attaches a full Impact Frame
          (`why`, `impact_areas`, `if_a`, `if_b`) to each question so the operator understands
          exactly what changes based on their answer.
        - Uses a Qualitative Convergence Gate (`converged` vs `continue`) — never a fake numeric score.
        """
        low = combined_message.lower()
        msg_low = message.strip().lower()
        skip_requested = (not force_interview) and any(
            skip in msg_low
            for skip in (
                "no questions",
                "skip questions",
                "don't ask",
                "dont ask",
                "just start",
                "start immediately",
                "proceed without",
            )
        )

        bounty_obj = str((bounty_doc or {}).get("operator_objective") or "").strip()
        bounty_md = str((bounty_doc or {}).get("markdown") or "")
        requirements: list[dict[str, Any]] = []
        constraints: list[dict[str, Any]] = [
            {
                "id": "CON-001",
                "status": "confirmed",
                "text": "Generic safety guardrails remain active (no data deletion/corruption, no DoS, strict ScopeGuard allowlist).",
            }
        ]
        assumptions: list[dict[str, Any]] = []
        open_questions: list[dict[str, Any]] = []

        if bounty_obj:
            requirements.append({"id": "REQ-001", "status": "confirmed", "text": bounty_obj})
        elif message.strip():
            requirements.append({"id": "REQ-001", "status": "proposed", "text": message.strip()[:260]})

        for i, rule in enumerate((bounty_doc or {}).get("must_not_do") or [], start=2):
            if i > 6:
                break
            constraints.append({"id": f"CON-{i:03d}", "status": "confirmed", "text": str(rule)[:220]})

        if skip_requested:
            return {
                "frame": {
                    "target": target,
                    "goal": bounty_obj or message.strip()[:200],
                    "bounty_id": str((bounty_doc or {}).get("bounty_id") or ""),
                },
                "requirements": requirements,
                "constraints": constraints,
                "assumptions": assumptions,
                "open_questions": [],
                "convergence": "converged",
            }

        oq_seq = 1
        full_text_low = f"{low}\n{bounty_obj.lower()}\n{bounty_md[:4000].lower()}"
        test_accounts = list((bounty_doc or {}).get("test_accounts") or [])

        # AI-first clarification analysis when a bounty brief or rich context is present and LLM is online:
        # Let the AI strategist analyze what is ALREADY answered in the bounty brief & operator message
        # and only ask genuinely smart, target-specific questions when a real gap would block execution.
        if self.router is not None and (bounty_doc is not None or has_md_attachment):
            try:
                acct_summary = [
                    {
                        "email": a.get("email") or a.get("username") or "",
                        "role": a.get("role") or "",
                        "has_password": bool(str(a.get("password") or "").strip()),
                        "has_token": bool(str(a.get("token") or "").strip()),
                        "notes": str(a.get("notes") or "")[:200],
                    }
                    for a in test_accounts
                    if isinstance(a, dict)
                ]
                ai_prompt = (
                    "You are deciding whether a bug bounty mission has enough information to start immediately, "
                    "or if there is a CRITICAL, target-specific gap that requires asking the operator 1 smart question.\n\n"
                    "STRICT RULES:\n"
                    "1. Read the Bounty Program Brief and Test Accounts carefully. NEVER ask about anything ALREADY "
                    "described in the bounty program brief (e.g., if a test account is already listed in the brief or "
                    "its notes explain how it is configured, do NOT ask generic 'do you have an account/password' boilerplate).\n"
                    "2. If target, objective, and scope are clear from the bounty brief, return `convergence: 'converged'` "
                    "and `open_questions: []` so autonomous testing starts immediately.\n"
                    "3. Only emit a question (max 2) if a SPECIFIC, non-obvious ambiguity would materially change the "
                    "attack plan or risk breaking program rules — and tailor the question specifically to THIS target.\n\n"
                    f"TARGET: {target}\n"
                    f"OPERATOR MESSAGE: {message[:1500]}\n"
                    f"TEST ACCOUNTS IN BRIEF: {json.dumps(acct_summary, ensure_ascii=False)}\n"
                    f"BOUNTY BRIEF EXCERPT:\n{bounty_md[:6000]}\n\n"
                    'Respond ONLY with JSON: {"convergence": "converged"|"continue", "open_questions": '
                    '[{"category": "...", "question": "...", "why": "...", "impact_areas": ["..."], "if_a": "...", "if_b": "..."}]}'
                )
                ai_resp = await self.router.chat(
                    role="orchestrator",
                    messages=[
                        {"role": "system", "content": "You are a senior bug bounty strategist performing smart pre-mission readiness checks. Respond in strict JSON only."},
                        {"role": "user", "content": ai_prompt},
                    ],
                    temperature=0.1,
                    max_tokens=700,
                )
                ai_data = ai_resp.parsed_json
                if not isinstance(ai_data, dict) and ai_resp.content:
                    m_ai = re.search(r"\{.*\}", ai_resp.content, re.DOTALL)
                    if m_ai:
                        ai_data = json.loads(m_ai.group(0))
                if isinstance(ai_data, dict) and ai_data.get("convergence") in ("converged", "continue"):
                    ai_oqs: list[dict[str, Any]] = []
                    for item in (ai_data.get("open_questions") or [])[:2]:
                        if isinstance(item, dict) and str(item.get("question") or "").strip():
                            ai_oqs.append(
                                {
                                    "id": f"OQ-{oq_seq:03d}",
                                    "category": str(item.get("category") or "strategy"),
                                    "blocking": True,
                                    "status": "open",
                                    "question": str(item.get("question")).strip(),
                                    "why": str(item.get("why") or "Clarifies a target-specific ambiguity before launching active probes.").strip(),
                                    "impact_areas": list(item.get("impact_areas") or ["tooling & strategy"]),
                                    "if_a": str(item.get("if_a") or "Tailors the attack plan to your answer.").strip(),
                                    "if_b": str(item.get("if_b") or "Proceeds with safe autonomous defaults.").strip(),
                                }
                            )
                            oq_seq += 1
                    return {
                        "frame": {
                            "target": target,
                            "goal": bounty_obj or message.strip() or "Full security assessment",
                            "bounty_id": str((bounty_doc or {}).get("bounty_id") or ""),
                        },
                        "requirements": requirements,
                        "constraints": constraints,
                        "assumptions": assumptions,
                        "open_questions": ai_oqs,
                        "convergence": "continue" if ai_oqs else "converged",
                    }
            except Exception:
                pass

        # Deterministic fallback (offline / no LLM / bare external target without a bounty brief):
        # Priority 1: Auth / tier / account boundary credentials — ONLY ask when NO account is
        # described in the bounty program brief and none was provided in chat.
        auth_goal_keywords = (
            "tier",
            "pro access",
            "lite",
            "subscription",
            "upgrade",
            "privilege",
            "escalat",
            "idor",
            "bola",
            "authenticated",
            "account",
            "role",
            "admin",
        )
        has_auth_goal = any(k in full_text_low for k in auth_goal_keywords)
        has_account_in_bounty = bool(test_accounts)
        parsed_creds = parse_account_details_from_text(combined_message)
        has_secret_in_text = bool(parsed_creds.get("password") or parsed_creds.get("token"))
        if has_auth_goal and not has_account_in_bounty and not has_secret_in_text:
            open_questions.append(
                {
                    "id": f"OQ-{oq_seq:03d}",
                    "category": "auth_credentials",
                    "blocking": True,
                    "status": "open",
                    "question": "Do you have a test account (password, session cookie, or Bearer/JWT token) for authenticated testing, or should I test unauthenticated only?",
                    "why": "Your objective targets account/tier/authorization boundaries. Without valid session credentials, authenticated BOLA/IDOR and tier-escalation probes cannot inspect gated endpoints.",
                    "impact_areas": ["auth & credentials", "tooling & strategy", "verification"],
                    "if_a": "If you share credentials/cookie/JWT (e.g. `password=...` or `token=...`): I will store them in the private vault and run full authenticated BOLA/mass-assignment/logic-abuse checks.",
                    "if_b": "If you want unauthenticated testing only: I will focus on public API exposure, client-side bundle/BaaS mining, auth-bypass flows, and side-door portals.",
                }
            )
            oq_seq += 1

        # Priority 2: Scope exclusions & rate-limit constraints when no bounty brief / .md file was supplied
        is_local_or_lan = any(
            p in target.lower()
            for p in ("127.0.0.1", "localhost", "192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.")
        )
        has_limits_mentioned = any(
            k in low
            for k in (
                "no limit",
                "no limitation",
                "no restrict",
                "exclude",
                "out of scope",
                "out-of-scope",
                "don't touch",
                "do not touch",
                "rate limit",
                "guardrail",
                "must not",
                "allowed",
                "any tool",
                "anything",
            )
        )
        if (bounty_doc is None and not has_md_attachment and not is_local_or_lan and not has_limits_mentioned) or (
            force_interview and not has_limits_mentioned and bounty_doc is None
        ):
            open_questions.append(
                {
                    "id": f"OQ-{oq_seq:03d}",
                    "category": "scope_constraints",
                    "blocking": True,
                    "status": "open",
                    "question": "Are there any specific exclusions, out-of-scope endpoints/subdomains, or rate limits I must obey (beyond standard non-destructive guardrails)?",
                    "why": "Without explicit exclusions, active scanners and fuzzers may probe sensitive subdomains or trigger WAF blocks/program disqualification.",
                    "impact_areas": ["scope", "rules & safety", "operations"],
                    "if_a": "If there are exclusions or RPS limits: I will hard-lock them into ScopeGuard and pacing rules before Phase 0 starts.",
                    "if_b": "If there are no extra restrictions: I will use all relevant installed tools & harnesses at full active depth while preserving generic non-destructive safety.",
                }
            )
            oq_seq += 1

        # Priority 3: Vague / bare-target request with no explicit objective or proof bar
        stripped_msg = re.sub(r"(?i)/(?:pen-test-[a-z-]+|run-[a-z-]+|interview-operator)\b", "", message).strip()
        stripped_msg = stripped_msg.replace(target, "").strip(" :-,.")
        if (bounty_doc is None and not has_md_attachment and len(stripped_msg) < 12) or (
            force_interview and not bounty_obj and len(stripped_msg) < 20
        ):
            open_questions.append(
                {
                    "id": f"OQ-{oq_seq:03d}",
                    "category": "objective_verification",
                    "blocking": True,
                    "status": "open",
                    "question": "What is your primary goal and what proof counts as success (e.g., auth/tier bypass, IDOR/BOLA, injection/RCE, exposed APIs, or broad full-surface assessment)?",
                    "why": "The Karpathy planning loop ranks every tool and hypothesis by its likelihood of proving your concrete success goal.",
                    "impact_areas": ["tooling & strategy", "verification"],
                    "if_a": "If you name a focused goal (e.g., tier escalation or IDOR): I will allocate Phase-0c planning and deep exploit chains directly to that attack class.",
                    "if_b": "If you want broad full-surface coverage: I will run balanced multi-layer discovery across web, API, auth, TLS, and known CVEs.",
                }
            )
            oq_seq += 1

        return {
            "frame": {
                "target": target,
                "goal": bounty_obj or stripped_msg or "Full security assessment",
                "bounty_id": str((bounty_doc or {}).get("bounty_id") or ""),
            },
            "requirements": requirements,
            "constraints": constraints,
            "assumptions": assumptions,
            "open_questions": open_questions[:3],
            "convergence": "continue" if any(q.get("blocking") and q.get("status") == "open" for q in open_questions) else "converged",
        }

    @staticmethod
    def _format_impact_framed_question(
        oq: dict[str, Any],
        *,
        index: int,
        total: int,
        autonomy_mode_label: str,
        header_prefix: str = "",
    ) -> str:
        """Render a single Socratic, impact-framed clarifying question (one at a time)."""
        impacts = ", ".join(f"`{a}`" for a in (oq.get("impact_areas") or [])) or "`scope`"
        parts: list[str] = []
        if header_prefix:
            parts.append(header_prefix.strip())
            parts.append("")
        parts.extend(
            [
                f"### Pre-Execution Clarification (`{oq.get('id', 'OQ-001')}` — Question {index} of {total})",
                f"**Question:** {oq.get('question', '')}",
                f"**Why I'm asking:** {oq.get('why', '')}",
                f"**Impact:** {impacts}",
                "**What changes based on your answer:**",
                f"- {oq.get('if_a', '')}",
                f"- {oq.get('if_b', '')}",
                "",
                f"_Answer above so I can lock in the **Mission Handoff Contract** before **{autonomy_mode_label}** execution starts (or type **`proceed`** to accept defaults & start now, or **`cancel`** to abort)._",
            ]
        )
        return "\n".join(parts)

    @staticmethod
    def _build_handoff_contract(ledger: dict[str, Any]) -> str:
        """Compile the converged Interview Ledger into a deterministic Mission Handoff Contract."""
        frame = ledger.get("frame") or {}
        reqs = ledger.get("requirements") or []
        cons = ledger.get("constraints") or []
        asms = ledger.get("assumptions") or []
        lines = [
            "## Mission Handoff Contract (Converged Intake Ledger)",
            f"- **Target:** `{frame.get('target', '')}`",
            f"- **Primary Goal:** {frame.get('goal', '')}",
            f"- **Convergence Gate:** `converged`",
        ]
        if reqs:
            lines.append("### Confirmed Requirements")
            for r in reqs:
                lines.append(f"- `{r['id']}` ({r.get('status', 'confirmed')}): {r['text']}")
        if cons:
            lines.append("### Must Preserve (Constraints & Guardrails)")
            for c in cons:
                lines.append(f"- `{c['id']}`: {c['text']}")
        if asms:
            lines.append("### Accepted Assumptions")
            for a in asms:
                lines.append(f"- `{a['id']}`: {a['text']}")
        return "\n".join(lines)

    async def handle_message(
        self,
        message: str,
        *,
        active_mission: dict[str, Any] | None = None,
        autonomy_mode: AutonomyMode = AutonomyMode.AUTONOMOUS,
        extra_allowlist: list[str] | None = None,
        offensive_mode: str | None = None,
        attachments: list[dict[str, Any]] | None = None,
    ) -> ChatTurnResult:
        if offensive_mode:
            self.offensive_mode = offensive_mode
        att_list = list(attachments or [])
        combined_message = message
        if att_list:
            att_blocks = []
            for att in att_list:
                fname = str(att.get("filename") or "instructions.txt").strip()
                content = str(att.get("content") or "").strip()
                if content:
                    att_blocks.append(f"[Attached Instruction File: {fname}]\n{content[:12000]}")
            if att_blocks:
                combined_message = (message.strip() + "\n\n" + "\n\n".join(att_blocks)).strip()

        has_active = bool(active_mission and active_mission.get("status") not in ("COMPLETE", "STOPPED", "FAILED"))
        target, cidrs, hosts, urls = extract_target_from_text(combined_message)

        # Resolve unambiguous Bounty Program IDs (BP-XXXX) or Profile IDs (BP-XXXX-APP-NN / APP-XXXX) in chat!
        resolved_bounty_id = ""
        resolved_profile_id = ""
        resolved_bounty_doc: dict[str, Any] | None = None
        pid_m = PROFILE_ID_RE.search(combined_message)
        bid_m = BOUNTY_ID_RE.search(combined_message)
        if pid_m and self.profile_library is not None:
            prof = self.profile_library.get_profile(pid_m.group(1))
            if prof is not None:
                resolved_profile_id = str(prof.get("profile_id") or "")
                resolved_bounty_id = str(prof.get("bounty_id") or "")
                if not target and prof.get("target"):
                    target = str(prof["target"])
                    if target.startswith(("http://", "https://")):
                        urls = [target] + [u for u in urls if u != target]
                    else:
                        hosts = [target] + [h for h in hosts if h != target]
        if bid_m and self.bounty_library is not None:
            bdoc = self.bounty_library.get_bounty(bid_m.group(1))
            if bdoc is not None:
                resolved_bounty_doc = bdoc
                resolved_bounty_id = str(bdoc.get("bounty_id") or bid_m.group(1)).upper()
        elif resolved_bounty_id and self.bounty_library is not None:
            resolved_bounty_doc = self.bounty_library.get_bounty(resolved_bounty_id)
        elif target and self.bounty_library is not None:
            auto_b = self.bounty_library.find_bounty_for_target(target)
            if auto_b is not None:
                resolved_bounty_doc = auto_b
                resolved_bounty_id = str(auto_b.get("bounty_id") or "").upper()
        if resolved_bounty_doc is None and self.bounty_library is not None and "/create-bounty-document" not in message.lower():
            fuzzy_b = self.bounty_library.find_bounty_in_text(combined_message)
            if fuzzy_b is not None:
                resolved_bounty_doc = fuzzy_b
                resolved_bounty_id = str(fuzzy_b.get("bounty_id") or "").upper()

        if resolved_bounty_doc is not None:
            b_primary, b_urls, b_hosts = self._extract_targets_from_bounty_doc(resolved_bounty_doc)
            if not target and b_primary:
                target = b_primary
            for u in b_urls:
                if u not in urls:
                    urls.append(u)
            for h in b_hosts:
                if h not in hosts:
                    hosts.append(h)

        if target and not is_bounty_portal_url(target):
            self.last_detected_target = target
            if self.profile_library is not None and att_list:
                self.profile_library.add_operator_context(
                    target,
                    mission_id=str((active_mission or {}).get("mission_id") or "chat"),
                    operator_attachments=att_list,
                    operator_notes=message,
                    kind="url" if target.startswith(("http://", "https://")) else "host",
                    bounty_id=resolved_bounty_id,
                )

        self.history.append({"role": "user", "content": combined_message[:6000]})
        self.history = self.history[-16:]

        # 0a. /update-bounty-document <BP-ID|APP-ID|URL> <update instructions> skill command
        if "/update-bounty-document" in message.lower():
            return await self._handle_bounty_update(
                message=message,
                combined_message=combined_message,
                resolved_bounty_id=resolved_bounty_id,
                routed_bid="",
                urls=urls,
                target=target,
                att_list=att_list,
            )

        # 0a2. /add-bounty-account <BP-ID|APP-ID|URL> <account details> skill command
        if "/add-bounty-account" in message.lower():
            if self.bounty_library is None:
                return ChatTurnResult(reply="Bounty document library is not initialized.", intent="add_bounty_account")
            ident = resolved_bounty_id or (bid_m.group(1).upper() if bid_m else "") or (pid_m.group(1).upper() if pid_m else "") or (urls[0] if urls else target)
            if not ident:
                reply = (
                    "Please specify a Bounty Program ID (e.g. `BP-0001`), Profile ID (`BP-0001-APP-01`), or target URL, plus account details:\n"
                    "`/add-bounty-account BP-0001 email=tester@example.com password=... role=lite login_url=https://...`"
                )
                return ChatTurnResult(reply=reply, intent="add_bounty_account")
            stripped = re.sub(r"(?i)/add-bounty-account", "", combined_message).strip()
            parsed = parse_account_details_from_text(stripped)
            res = self.bounty_library.add_account(
                ident,
                email=parsed["email"],
                username=parsed["username"],
                password=parsed["password"],
                token=parsed["token"],
                role=parsed["role"],
                login_url=parsed["login_url"],
                target_asset=parsed["target_asset"],
                notes=parsed["notes"],
                sync_remote=True,
            )
            if not res.get("ok"):
                reply = f"Could not add account to `{ident}`: {res.get('error', 'unknown error')}"
                self.history.append({"role": "assistant", "content": reply})
                return ChatTurnResult(reply=reply, intent="add_bounty_account", metadata=res)
            b = res["bounty"]
            acc = res["account"]
            sync_ok = bool((res.get("git_sync") or {}).get("ok"))
            await self._emit(
                "bounty_document_created",
                {
                    "bounty_id": b.get("bounty_id", ""),
                    "slug": b["slug"],
                    "program_name": b["program_name"],
                    "last_updated": b["last_updated"],
                },
            )
            reply = (
                f"Added test account (`{acc.get('username') or 'token'}`, role: `{acc.get('role')}`) to bounty program "
                f"**`{b.get('bounty_id')}`** (**{b.get('program_name')}**) in `bounties/{b.get('file_stem')}.md`.\n"
                f"- **Total Test Accounts on `{b.get('bounty_id')}`:** {len(b.get('test_accounts') or [])}\n"
                f"- **GitHub Vault:** {'Committed & pushed' if sync_ok else 'Saved locally'}"
            )
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(
                reply=reply,
                intent="add_bounty_account",
                detected_target=acc.get("target_asset") or target,
                metadata={"bounty_id": b.get("bounty_id"), "slug": b["slug"], "accounts_count": len(b.get("test_accounts") or [])},
            )

        # 0. /create-bounty-document <url>, natural-language bounty documentation,
        #    OR assisted follow-up completion when a previous bounty fetch needed operator help!
        is_completing_draft = bool(
            self.pending_bounty_draft is not None
            and not message.strip().startswith("/")
            and not self._is_bounty_launch_confirmation(message)
            and message.strip().lower() not in ("cancel", "abort", "stop", "skip", "no")
            and (len(combined_message.strip()) >= 40 or bool(att_list) or bool(urls))
        )
        if self.pending_bounty_draft is not None and message.strip().lower() in ("cancel", "abort", "skip", "no"):
            self.pending_bounty_draft = None
            reply = "Cancelled the pending bounty document draft."
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(reply=reply, intent="question")

        is_bounty_doc_turn = is_completing_draft or self._is_bounty_doc_request(
            message,
            urls,
            has_explicit_bp_id=bool(bid_m),
        )
        if is_bounty_doc_turn:
            if self.bounty_library is None:
                reply = "Bounty document library is not initialized on this runtime."
                return ChatTurnResult(reply=reply, intent="create_bounty_document")
            draft_url = str((self.pending_bounty_draft or {}).get("url") or "")
            bounty_url = (urls[0] if urls else "") or draft_url
            if not bounty_url and not att_list and len(combined_message.strip()) < 60:
                reply = (
                    "Please provide the bug bounty program URL (or paste/attach the program rules), e.g.:\n"
                    "`/create-bounty-document https://hack.cert.pl/programs/cert-polska/bug-bounty-cert-polska/editions/2`"
                )
                return ChatTurnResult(reply=reply, intent="create_bounty_document")
            pasted = re.sub(r"(?i)/create-bounty-document\b", "", message).strip()
            # If the operator only sent the command + bare URL, don't treat the bare URL alone as a custom brief
            if bounty_url and pasted.rstrip("/").lower() == bounty_url.rstrip("/").lower():
                pasted = ""
            # Strip natural-language wrapper phrases when only a portal URL was supplied
            if bounty_url and is_bounty_portal_url(bounty_url):
                remainder = pasted.replace(bounty_url, "").strip(" :-,.")
                if len(remainder) < 50 and not is_completing_draft:
                    pasted = ""
            res = await self.bounty_library.create_from_url(
                bounty_url or "operator-pasted-bounty",
                pasted_text=pasted,
                attachments=att_list,
                sync_remote=False,
            )
            if not res.get("ok"):
                if bounty_url:
                    self.pending_bounty_draft = {
                        "url": bounty_url,
                        "original_message": message[:600],
                    }
                reply = (
                    f"Could not fetch complete policy content from `{bounty_url}`: {res.get('error', 'unknown error')}\n\n"
                    "**How to complete this in 1 step:** Paste the program text or attach a `.md`/`.txt` file in your next message — "
                    "I will immediately build and save the official **`BP-XXXX-*.md`** document to your private GitHub vault."
                )
                self.history.append({"role": "assistant", "content": reply})
                return ChatTurnResult(reply=reply, intent="create_bounty_document", metadata=res)
            self.pending_bounty_draft = None
            b = res["bounty"]
            bid_created = str(b.get("bounty_id") or "").upper()
            if bid_created:
                self.last_session_bounty_id = bid_created
            sync_info: dict[str, Any] = {"ok": False, "last_sync_status": "local_only"}
            if (
                self.profile_library is not None
                and self.profile_library.auto_sync
                and self.profile_library.repo_dir is not None
                and (self.profile_library.repo_dir / ".git").exists()
            ):
                sync_info = await asyncio.to_thread(
                    self.profile_library.sync_to_remote,
                    f"bounty-{b['slug']}",
                    f"add bounty program brief {b['program_name']}",
                )
            await self._emit(
                "bounty_document_created",
                {
                    "bounty_id": bid_created,
                    "slug": b["slug"],
                    "program_name": b["program_name"],
                    "source_url": b["source_url"],
                    "last_updated": b["last_updated"],
                    "git_sync": sync_info.get("last_sync_status", "local_only"),
                },
            )
            primary_target, b_urls_created, b_hosts_created = self._extract_targets_from_bounty_doc(b)
            in_scope_assets = [
                str(item.get("asset", "")).strip()
                for item in (b.get("in_scope_targets") or [])
                if isinstance(item, dict) and str(item.get("asset", "")).strip()
            ]
            if primary_target:
                self.last_detected_target = primary_target
                self.pending_bounty_confirmation = {
                    "bounty_id": bid_created,
                    "slug": b["slug"],
                    "file_stem": b.get("file_stem", b["slug"]),
                    "program_name": b["program_name"],
                    "primary_target": primary_target,
                    "urls": b_urls_created,
                    "hosts": b_hosts_created,
                    "in_scope_assets": in_scope_assets[:10],
                    "markdown": b.get("markdown", ""),
                    "md_filename": f"{b.get('file_stem', b['slug'])}.md",
                }
            sync_label = (
                "Committed & pushed to private GitHub vault"
                if sync_info.get("ok")
                else f"Saved locally ({sync_info.get('last_sync_status', 'local_only')})"
            )
            ask_line = (
                f"\n\n**Next step:** Would you like me to start a pen-test on **`{primary_target}`** now "
                f"(using **`{bid_created}`** scope and guardrails) to pursue the financial reward? "
                f"Reply **`yes`** (or say *\"Start execution of this bounty program\"*) to launch, or name another in-scope target."
                if primary_target
                else "\n\n**Next step:** Confirm the exact in-scope target URL/host if you would like me to start a pen-test under these bounty rules."
            )
            obj_line = (
                f"- **Primary Objective:** {b['operator_objective']}\n"
                if b.get("operator_objective")
                else ""
            )
            accts_cnt = len(b.get("test_accounts") or [])
            audit = b.get("understanding_audit") or {}
            u_gaps = [g for g in (audit.get("unverified_gaps") or []) if isinstance(g, dict)]
            gaps_block = ""
            if u_gaps:
                gap_lines = "\n".join(
                    f"  - **{g.get('category', 'Policy')}** (`Unverified from provided context`): {g.get('detail', '')}"
                    for g in u_gaps[:4]
                )
                gaps_block = f"\n- **Program Understanding Audit ({len(u_gaps)} unverified gap(s) flagged in doc):**\n{gap_lines}"
            reply = (
                f"Created bug bounty program document **`bounties/{b.get('file_stem', b['slug'])}.md`** "
                f"(ID: **`{bid_created}`**) for **{b['program_name']}** ({b['platform']}).\n"
                f"{obj_line}"
                f"- **GitHub Vault:** {sync_label}\n"
                f"- **Reward Summary:** `{b.get('reward_summary', 'See document')}`\n"
                f"- **In-Scope Targets ({len(in_scope_assets)}):** {', '.join(f'`{a}`' for a in in_scope_assets[:5]) or '_see brief_'}\n"
                f"- **Qualifying Reward Entries:** {len(b.get('qualifying_findings') or [])} | "
                f"**Must-Not-Do Guardrails:** {len(b.get('must_not_do') or [])} | "
                f"**Test Accounts:** {accts_cnt}"
                f"{gaps_block}"
                f"{ask_line}"
            )
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(
                reply=reply,
                intent="create_bounty_document",
                detected_target=primary_target,
                metadata={
                    "bounty_id": bid_created,
                    "slug": b["slug"],
                    "md_path": b.get("md_path"),
                    "git_synced": bool(sync_info.get("ok")),
                    "awaiting_pentest_confirmation": bool(primary_target),
                    "primary_target": primary_target,
                },
            )

        # 0b. Affirmative confirmation (short OR natural-language) to start pen-test for the just-documented bounty program
        if self.pending_bounty_confirmation is not None:
            low_msg = message.strip().lower()
            pending_bid = str(self.pending_bounty_confirmation.get("bounty_id") or "").upper()
            named_different_bounty = bool(bid_m and bid_m.group(1).upper() != pending_bid)
            if not named_different_bounty and not target and self._is_bounty_launch_confirmation(message):
                pending = self.pending_bounty_confirmation
                self.pending_bounty_confirmation = None
                ptarget = str(pending["primary_target"])
                b_cidrs: list[str] = []
                b_hosts = list(pending.get("hosts") or [])
                b_urls = list(pending.get("urls") or [])
                if ptarget.startswith(("http://", "https://")) and ptarget not in b_urls:
                    b_urls.insert(0, ptarget)
                elif ptarget and not ptarget.startswith(("http://", "https://")) and ptarget not in b_hosts:
                    b_hosts.insert(0, ptarget)
                self.last_detected_target = ptarget
                reply = (
                    f"Confirmed! Launching pen-test on **`{ptarget}`** for bounty program **{pending['program_name']}** "
                    f"(**`{pending_bid}`**) in `{autonomy_mode.value}` mode with `bounties/{pending.get('file_stem', pending['slug'])}.md` attached as scope & guardrail instructions."
                )
                self.history.append({"role": "assistant", "content": reply})
                return ChatTurnResult(
                    reply=reply,
                    intent="start_mission",
                    detected_target=ptarget,
                    detected_cidrs=b_cidrs,
                    detected_hosts=b_hosts,
                    detected_urls=b_urls,
                    should_start_mission=True,
                    metadata={
                        "command_type": "pen-test-app" if b_urls else "pen-test-device",
                        "bounty_id": pending_bid,
                        "bounty_slug": pending["slug"],
                        "bounty_attachment": {
                            "filename": pending["md_filename"],
                            "content": pending["markdown"],
                            "content_type": "text/markdown",
                        },
                    },
                )
            elif low_msg in ("no", "n", "cancel", "skip", "not now"):
                self.pending_bounty_confirmation = None
                reply = "Understood — keeping the bounty document in the vault without launching a pen-test."
                self.history.append({"role": "assistant", "content": reply})
                return ChatTurnResult(reply=reply, intent="question")

        # 0c. Operator answering Socratic pre-mission interview (progressive ledger + convergence gate)
        if self.pending_mission_intake is not None and not message.strip().startswith("/"):
            low_ans = message.strip().lower()
            if low_ans in ("cancel", "abort", "stop", "never mind", "nevermind", "no"):
                self.pending_mission_intake = None
                reply = "Cancelled the pending mission launch. Tell me whenever you're ready to start a new assessment."
                self.history.append({"role": "assistant", "content": reply})
                return ChatTurnResult(reply=reply, intent="question")

            pending = self.pending_mission_intake
            ptarget = str(pending["target"])
            p_bounty_id = str(pending.get("bounty_id") or "")
            p_meta = dict(pending.get("metadata") or {})
            ledger = pending.get("ledger") or {"requirements": [], "constraints": [], "assumptions": [], "open_questions": []}
            answers_log: list[str] = list(pending.get("answers_log") or [])
            answers_log.append(combined_message)
            pending["answers_log"] = answers_log

            # Mark the active open question resolved and record it in the Interview Ledger
            open_qs = [q for q in (ledger.get("open_questions") or []) if q.get("status") == "open"]
            fast_proceed = low_ans in ("proceed", "go", "go ahead", "start", "start now", "skip", "defaults", "proceed as-is")
            resolved_id = ""
            if fast_proceed:
                for idx_a, q in enumerate(open_qs, start=len(ledger.get("assumptions") or []) + 1):
                    q["status"] = "accepted_default"
                    ledger.setdefault("assumptions", []).append(
                        {"id": f"ASM-{idx_a:03d}", "text": f"Operator opted to proceed with default handling for `{q['id']}` ({q.get('category', '')})."}
                    )
                resolved_id = ", ".join(q["id"] for q in open_qs)
            elif open_qs:
                cur_q = open_qs[0]
                cur_q["status"] = "resolved"
                cur_q["answer"] = combined_message[:600]
                resolved_id = str(cur_q["id"])
                cat = str(cur_q.get("category") or "")
                if cat == "scope_constraints":
                    cid = f"CON-{len(ledger.get('constraints') or []) + 1:03d}"
                    ledger.setdefault("constraints", []).append({"id": cid, "status": "confirmed", "text": combined_message[:300]})
                else:
                    rid = f"REQ-{len(ledger.get('requirements') or []) + 1:03d}"
                    ledger.setdefault("requirements", []).append({"id": rid, "status": "confirmed", "text": f"[{cat}] {combined_message[:300]}"})

            # If operator supplied credentials/token in their reply and we have a linked bounty doc, persist to vault!
            parsed_ans_creds = parse_account_details_from_text(combined_message)
            if p_bounty_id and self.bounty_library is not None and (parsed_ans_creds.get("password") or parsed_ans_creds.get("token")):
                try:
                    self.bounty_library.add_account(
                        p_bounty_id,
                        email=parsed_ans_creds.get("email", ""),
                        username=parsed_ans_creds.get("username", ""),
                        password=parsed_ans_creds.get("password", ""),
                        token=parsed_ans_creds.get("token", ""),
                        role=parsed_ans_creds.get("role", "standard"),
                        login_url=parsed_ans_creds.get("login_url", ""),
                        target_asset=ptarget,
                        notes="Provided during pre-mission clarifying intake.",
                        sync_remote=False,
                    )
                    refreshed_b = self.bounty_library.get_bounty(p_bounty_id)
                    if refreshed_b is not None:
                        file_stem = str(refreshed_b.get("file_stem") or refreshed_b.get("slug") or "bounty")
                        p_meta["bounty_attachment"] = {
                            "filename": f"{file_stem}.md",
                            "content": str(refreshed_b.get("markdown", "")),
                            "content_type": "text/markdown",
                        }
                except Exception:
                    pass

            # Qualitative Convergence Gate: check if another blocking OQ remains!
            remaining_blocking = [
                q for q in (ledger.get("open_questions") or []) if q.get("status") == "open" and q.get("blocking")
            ]
            if remaining_blocking and len(answers_log) < 3:
                ledger["convergence"] = "continue"
                total_qs = len(ledger.get("open_questions") or [])
                asked_so_far = total_qs - len(remaining_blocking) + 1
                next_q = remaining_blocking[0]
                prefix = f"**Ledger Updated:** Recorded `{resolved_id}` -> running qualitative convergence check (`continue` — 1 blocking question remaining)."
                reply = self._format_impact_framed_question(
                    next_q,
                    index=asked_so_far,
                    total=total_qs,
                    autonomy_mode_label=autonomy_mode.value,
                    header_prefix=prefix,
                )
                self.history.append({"role": "assistant", "content": reply})
                return ChatTurnResult(
                    reply=reply,
                    intent="clarify_mission",
                    detected_target=ptarget,
                    detected_cidrs=list(pending.get("cidrs") or []),
                    detected_hosts=list(pending.get("hosts") or []),
                    detected_urls=list(pending.get("urls") or []),
                    should_start_mission=False,
                    metadata={
                        **p_meta,
                        "awaiting_clarification": True,
                        "active_oq_id": next_q["id"],
                        "convergence": "continue",
                    },
                )

            # Converged! Build Mission Handoff Contract and launch autonomous execution
            ledger["convergence"] = "converged"
            handoff_md = self._build_handoff_contract(ledger)
            self.pending_mission_intake = None
            p_meta["clarification_answers"] = "\n".join(answers_log) + "\n\n" + handoff_md
            p_meta["original_prompt"] = str(pending.get("original_prompt") or "")
            p_meta["handoff_contract"] = handoff_md
            p_meta["convergence"] = "converged"
            reply = (
                f"**Convergence Gate: `converged`** — Mission Handoff Contract locked in for **`{ptarget}`**.\n\n"
                f"Launching full assessment in **`{autonomy_mode.value}`** mode:\n"
                f"**Phase 0a Intake → Phase 0b Parallel Profiling → Phase 0c Karpathy Plan Refinement → Autonomous Execution → Qualifying Bounty Reports**."
            )
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(
                reply=reply,
                intent="start_mission",
                detected_target=ptarget,
                detected_cidrs=list(pending.get("cidrs") or []),
                detected_hosts=list(pending.get("hosts") or []),
                detected_urls=list(pending.get("urls") or []),
                should_start_mission=True,
                metadata=p_meta,
            )

        # 0d. Direct Q&A about mission findings, bounty reward status, or why a run stopped:
        #     ALWAYS answer directly from mission state with ZERO tool executions and ZERO new mission launches!
        explicit_url_or_ip, _, _, _ = extract_target_from_text(message)
        if self._is_mission_results_question(message, has_explicit_target=bool(explicit_url_or_ip)):
            return self._answer_mission_results_question(
                message=message,
                mission_info=active_mission,
            )

        # 1a. Live Operator Steering during an actively running mission!
        # Must run BEFORE start_bounty_mission so corrective messages mentioning the current
        # target or BP-XXXX steer the active mission instead of spawning a duplicate one.
        if has_active and active_mission is not None:
            active_target = str(active_mission.get("target") or "").strip().rstrip("/")
            same_or_no_target = (not target) or (target.strip().rstrip("/") == active_target)
            low_m = message.strip().lower()
            explicit_new_mission = low_m.startswith("/pen-test-") or "new mission" in low_m or "start a new" in low_m
            is_bounty_edit = self._is_bounty_update_request(message, resolved_bounty_doc)
            is_inspect_only = any(h in low_m for h in BOUNTY_INSPECT_HINTS) and not any(
                w in low_m for w in ("stop", "don't", "dont", "avoid", "skip", "focus", "instead", "wrong", "fix", "use ", "try ", "check ", "test ")
            )
            is_operator_question = (
                message.strip().endswith("?")
                or low_m.startswith(("what ", "what's ", "whats ", "why ", "how ", "did ", "does ", "do ", "is ", "are ", "can you ", "could you ", "explain ", "tell me "))
            ) and not any(
                w in low_m for w in ("stop using", "don't use", "dont use", "avoid ", "skip ", "focus on", "switch to", "instead of")
            )
            if same_or_no_target and not explicit_new_mission and not is_bounty_edit and not is_inspect_only and not is_operator_question and not self._is_pure_info_question(message, target):
                reply = (
                    f"Applied your corrective instruction to active mission `{active_mission.get('mission_id')}` "
                    f"on `{active_target or target}`. The planner will prioritize it on the very next iteration."
                )
                self.history.append({"role": "assistant", "content": reply})
                return ChatTurnResult(
                    reply=reply,
                    intent="steer_mission",
                    detected_target=active_target or target or self.last_detected_target,
                    should_steer_mission=True,
                )

        # 1. Smart Intent & Vault Bounty Router (LLM + deterministic fast-paths)
        has_md_attachment = any(
            str(a.get("filename") or "").strip().lower().endswith(".md") and str(a.get("content") or "").strip()
            for a in att_list
        )
        route = await self._classify_operator_intent(
            message=combined_message,
            resolved_bounty_doc=resolved_bounty_doc,
            target=target,
            has_active=has_active,
            has_md_attachment=has_md_attachment,
        )
        routed_intent = str(route.get("intent") or "default")
        routed_bid = str(route.get("bounty_id") or "").strip().upper()
        ungrounded_rejected_bid = ""
        if routed_bid and resolved_bounty_doc is None and self.bounty_library is not None:
            llm_bdoc = self.bounty_library.get_bounty(routed_bid)
            if llm_bdoc is not None:
                if self._is_bounty_grounded_in_turn(llm_bdoc, combined_message):
                    resolved_bounty_doc = llm_bdoc
                    resolved_bounty_id = str(llm_bdoc.get("bounty_id") or routed_bid).upper()
                    b_primary, b_urls, b_hosts = self._extract_targets_from_bounty_doc(llm_bdoc)
                    if not target and b_primary:
                        target = b_primary
                        self.last_detected_target = target
                    for u in b_urls:
                        if u not in urls:
                            urls.append(u)
                    for h in b_hosts:
                        if h not in hosts:
                            hosts.append(h)
                else:
                    # Hard Anti-Hijack Guard: refuse to silently bind an unrelated historical vault bounty
                    ungrounded_rejected_bid = routed_bid
                    if self.event_logger:
                        self.event_logger.warning(
                            EventCategory.ORCHESTRATOR,
                            "BOUNTY_ROUTE_REJECTED_UNGROUNDED",
                            f"Rejected ungrounded LLM bounty match '{routed_bid}' for message: {message[:160]}",
                            component="chat_agent",
                            details={
                                "rejected_bounty_id": routed_bid,
                                "session_active_bounty_id": self.last_session_bounty_id,
                            },
                        )

        # If the operator asked to start/execute a bounty program ("this bounty program", "get the reward")
        # but no grounded target or session bounty exists, NEVER silently hijack another program — ask clearly!
        if (
            not target
            and resolved_bounty_doc is None
            and (
                ungrounded_rejected_bid
                or routed_intent == "start_bounty_mission"
                or (
                    any(k in message.lower() for k in ("this bounty", "bounty program", "the reward", "financial reward"))
                    and any(v in message.lower() for v in ("start", "execute", "run", "launch", "pen-test", "pentest", "get ", "earn", "win "))
                )
            )
        ):
            index = self.bounty_library.get_vault_bounty_index() if self.bounty_library is not None else []
            lines = [
                "**Target Confirmation Needed — No Active Bounty Program Locked in This Session**",
                "",
                "I will **not** guess or silently launch against a previous vault program from another session.",
            ]
            if index:
                lines.append("")
                lines.append("Stored programs currently in your vault:")
                for item in index[:10]:
                    lines.append(
                        f"- **`{item['bounty_id']}`** — **{item['program_name']}** (`{item['primary_target'] or 'n/a'}`)"
                    )
            lines.extend(
                [
                    "",
                    "**How to proceed:**",
                    "- Reply with the **`BP-XXXX`** ID or target URL/domain you want me to pen-test (e.g. `Start BP-0005` or `Pen-test https://komunikator.narodowy.gov.pl`), **OR**",
                    "- If the bounty program we just discussed wasn't saved to the vault yet, run `/create-bounty-document <url>` (or paste its rules) first so I save it to `bounties/BP-XXXX-*.md` and lock its scope.",
                ]
            )
            reply = "\n".join(lines)
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(
                reply=reply,
                intent="clarify_mission",
                metadata={
                    "awaiting_target_disambiguation": True,
                    "rejected_ungrounded_bounty_id": ungrounded_rejected_bid,
                },
            )

        if routed_intent == "update_bounty_document":
            return await self._handle_bounty_update(
                message=message,
                combined_message=combined_message,
                resolved_bounty_id=resolved_bounty_id,
                routed_bid=routed_bid if not ungrounded_rejected_bid else "",
                urls=urls,
                target=target,
                att_list=att_list,
            )

        if routed_intent == "add_bounty_account" and self.bounty_library is not None:
            ident = (
                resolved_bounty_id
                or (routed_bid if not ungrounded_rejected_bid else "")
                or self.last_session_bounty_id
                or (urls[0] if urls else target)
            )
            parsed_nl_acc = parse_account_details_from_text(combined_message)
            if ident and (parsed_nl_acc.get("email") or parsed_nl_acc.get("username") or parsed_nl_acc.get("token")):
                res = self.bounty_library.add_account(
                    ident,
                    email=parsed_nl_acc["email"],
                    username=parsed_nl_acc["username"],
                    password=parsed_nl_acc["password"],
                    token=parsed_nl_acc["token"],
                    role=parsed_nl_acc["role"],
                    login_url=parsed_nl_acc["login_url"],
                    target_asset=parsed_nl_acc["target_asset"],
                    notes=parsed_nl_acc["notes"],
                    sync_remote=True,
                )
                if res.get("ok"):
                    b = res["bounty"]
                    acc = res["account"]
                    await self._emit(
                        "bounty_document_created",
                        {
                            "bounty_id": b.get("bounty_id", ""),
                            "slug": b["slug"],
                            "program_name": b["program_name"],
                            "last_updated": b["last_updated"],
                        },
                    )
                    reply = (
                        f"Added/updated test account (`{acc.get('username') or 'token'}`, role: `{acc.get('role')}`) "
                        f"in **`{b.get('bounty_id')}`** (**{b.get('program_name')}**) via `/add-bounty-account`.\n"
                        f"- **File:** `bounties/{b.get('file_stem')}.md`\n"
                        f"- **Total Test Accounts:** {len(b.get('test_accounts') or [])}"
                    )
                    self.history.append({"role": "assistant", "content": reply})
                    return ChatTurnResult(
                        reply=reply,
                        intent="add_bounty_account",
                        detected_target=acc.get("target_asset") or target,
                        metadata={"skill": "add-bounty-account", "bounty_id": b.get("bounty_id"), "slug": b["slug"]},
                    )

        if routed_intent == "inspect_bounty":
            return await self._handle_bounty_inspection(
                message=message,
                bdoc=resolved_bounty_doc,
            )

        if routed_intent in ("question", "clarify"):
            ctx = self._gather_live_context(active_mission=active_mission)
            reply = await self._answer_info_question(
                message,
                ctx,
                mode=routed_intent,
                bounty_doc=resolved_bounty_doc,
            )
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(
                reply=reply,
                intent=routed_intent,
                detected_target=target or self.last_detected_target,
                should_start_mission=False,
                should_steer_mission=False,
                metadata={"bounty_id": resolved_bounty_id} if resolved_bounty_id else {},
            )

        is_explicit_interview = message.strip().lower().startswith("/interview-operator")
        if is_explicit_interview and not target:
            reply = (
                "### Pre-Execution Clarification (`OQ-001` — Frame)\n"
                "**Question:** Which target URL, host, IP, or Vault Bounty Program ID (e.g. `BP-0004`) should we assess?\n"
                "**Why I'm asking:** ScopeGuard requires an explicit authorized target before any planning or probing can begin.\n"
                "**Impact:** `scope`, `rules & safety`\n"
                "**What changes based on your answer:**\n"
                "- If you give a `BP-XXXX` ID: I will load the bounty rules, guardrails, and unverified gaps automatically.\n"
                "- If you give a URL/host: I will run a quick Socratic intake to clarify goals, credentials, and exclusions before launching."
            )
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(reply=reply, intent="clarify_mission")

        if target and (
            is_explicit_interview
            or routed_intent == "start_bounty_mission"
            or self._wants_full_mission(combined_message)
            or (has_md_attachment and not has_active)
        ):
            cmd_type = detect_command_type(combined_message)
            if cmd_type == "custom" and target.startswith(("http://", "https://")):
                cmd_type = "pen-test-app"
            meta_out: dict[str, Any] = {
                "command_type": cmd_type,
                "attachments_count": len(att_list),
                "bounty_id": resolved_bounty_id,
                "profile_id": resolved_profile_id,
            }
            bounty_details = ""
            if resolved_bounty_doc is not None:
                file_stem = str(resolved_bounty_doc.get("file_stem") or resolved_bounty_doc.get("slug") or "bounty")
                meta_out["bounty_attachment"] = {
                    "filename": f"{file_stem}.md",
                    "content": str(resolved_bounty_doc.get("markdown", "")),
                    "content_type": "text/markdown",
                }
                rec_off = str(resolved_bounty_doc.get("recommended_offensive_mode") or "").strip()
                if rec_off:
                    meta_out["recommended_offensive_mode"] = rec_off
                obj = str(resolved_bounty_doc.get("operator_objective") or "").strip()
                accts_cnt = len(resolved_bounty_doc.get("test_accounts") or [])
                bounty_details = (
                    f"\n- **Vault Brief Loaded:** `bounties/{file_stem}.md` (**`{resolved_bounty_id}`** — {resolved_bounty_doc.get('program_name')})"
                    + (f"\n- **Primary Objective:** {obj}" if obj else "")
                    + f"\n- **Test Accounts Loaded:** {accts_cnt} | **In-Scope Assets:** {len(resolved_bounty_doc.get('in_scope_targets') or [])}"
                )
            id_note = f" (linked to `{resolved_bounty_id}`)" if resolved_bounty_id else ""

            # Socratic Impact-Framed Pre-Mission Interview (runs even in autonomous mode so goals,
            # auth access, and limitations are crystal clear before launching autonomous execution!)
            ledger = await self._build_mission_intake_ledger(
                message=message,
                combined_message=combined_message,
                target=target,
                bounty_doc=resolved_bounty_doc,
                has_md_attachment=has_md_attachment,
                force_interview=is_explicit_interview,
            )
            blocking_qs = [
                q for q in (ledger.get("open_questions") or []) if q.get("status") == "open" and q.get("blocking")
            ]
            if blocking_qs:
                self.pending_mission_intake = {
                    "target": target,
                    "cidrs": list(cidrs),
                    "hosts": list(hosts),
                    "urls": list(urls),
                    "bounty_id": resolved_bounty_id,
                    "original_prompt": combined_message,
                    "metadata": meta_out,
                    "ledger": ledger,
                    "answers_log": [],
                }
                bounty_banner = (
                    f" | **Bounty Program:** `{resolved_bounty_id}` — **{resolved_bounty_doc.get('program_name')}**"
                    if resolved_bounty_doc is not None and resolved_bounty_id
                    else ""
                )
                header = (
                    f"> **Target Lock:** `{target}`{bounty_banner} (workflow: `{cmd_type}`)\n"
                    f"Target detected: `{target}`{id_note} (workflow: `{cmd_type}`).{bounty_details}"
                )
                reply = self._format_impact_framed_question(
                    blocking_qs[0],
                    index=1,
                    total=len(blocking_qs),
                    autonomy_mode_label=autonomy_mode.value,
                    header_prefix=header,
                )
                self.history.append({"role": "assistant", "content": reply})
                return ChatTurnResult(
                    reply=reply,
                    intent="clarify_mission",
                    detected_target=target,
                    detected_cidrs=cidrs,
                    detected_hosts=hosts,
                    detected_urls=urls,
                    should_start_mission=False,
                    metadata={
                        **meta_out,
                        "clarifying_questions": [q["question"] for q in blocking_qs],
                        "active_oq_id": blocking_qs[0]["id"],
                        "convergence": "continue",
                        "awaiting_clarification": True,
                    },
                )

            handoff_md = self._build_handoff_contract(ledger)
            meta_out["handoff_contract"] = handoff_md
            meta_out["convergence"] = "converged"
            reply = (
                f"Target detected: `{target}`{id_note} (workflow: `{cmd_type}`).{bounty_details}\n\n"
                f"**Convergence Gate: `converged`** — launching structured mission: **Phase 0a Intake → Phase 0b Parallel Profiling → "
                f"Phase 0c Karpathy Iterative Plan Refinement → Execution → Qualifying Bounty Reports** (`{autonomy_mode.value}` mode)."
            )
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(
                reply=reply,
                intent="start_mission",
                detected_target=target,
                detected_cidrs=cidrs,
                detected_hosts=hosts,
                detected_urls=urls,
                should_start_mission=True,
                metadata=meta_out,
            )

        # 2. If a background mission is actively running and the user is steering it (not asking a pure host question)
        if has_active and not self._is_pure_info_question(message, target) and (not target or target == active_mission.get("target")):
            reply = "Injected your instruction into the active mission planner."
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(
                reply=reply,
                intent="steer_mission",
                detected_target=target or str(active_mission.get("target") or self.last_detected_target),
                should_steer_mission=True,
            )

        ctx = self._gather_live_context(active_mission=active_mission)

        # 3. Pure host/config/tools/policy Q&A (no target, no discovery, no investigation verb)
        if not att_list and self._is_pure_info_question(message, target):
            reply = await self._answer_info_question(message, ctx)
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(
                reply=reply,
                intent="question",
                detected_target=self.last_detected_target,
            )

        # 4. Iterative ReAct Tool-Calling Loop (discovery, LAN device investigation, web/app assessment, etc.)
        message = combined_message
        self._stop_requested = False
        self.is_running = True
        tool_runs: list[ToolRunRecord] = []
        seen_calls: set[str] = set()
        installed_set = set(ctx["tools"]["installed"])
        tool_catalog = self._build_tool_catalog(installed_set)
        available_tool_names = {t["tool"] for t in tool_catalog}
        local_subnets = list(ctx["network"].get("local_subnets") or [])

        effective_target = target or self.last_detected_target
        is_discovery = any(h in message.strip().lower() for h in DISCOVERY_HINTS) and not target
        if is_discovery:
            effective_target = ""

        scope_guard = self._build_ephemeral_scope_guard(
            primary_target=effective_target,
            cidrs=cidrs,
            hosts=hosts,
            urls=urls,
            extra_allowlist=extra_allowlist or [],
            local_subnets=local_subnets,
        )

        final_llm_report = ""
        try:
            # Broadcast initial planned steps before step 1 begins
            init_plan = self._build_dynamic_plan(
                message=message,
                target=effective_target,
                tool_runs=tool_runs,
                seen_calls=seen_calls,
                available_tools=available_tool_names,
            )
            await self._emit("plan_updated", {"plan": init_plan, "target": effective_target})

            for step in range(1, self.max_iterations + 1):
                if self._stop_requested:
                    break

                self.active_phase = "PLANNING_LLM"
                self.active_tool = ""
                await self._emit(
                    "activity_update",
                    {
                        "phase": "PLANNING_LLM",
                        "status": "RUNNING",
                        "step_num": step,
                        "detail": f"Step {step}/{self.max_iterations}: Choosing next assessment tool...",
                    },
                )

                decision = await self._plan_next_step(
                    message=message,
                    target=effective_target,
                    ctx=ctx,
                    tool_catalog=tool_catalog,
                    tool_runs=tool_runs,
                    step=step,
                )

                # Anti-laziness guard: never accept a generic final_answer with 0 tools run
                # when the operator asked to investigate a target or discover LAN devices.
                if decision is None or (
                    decision.get("action") == "final_answer"
                    and len(tool_runs) == 0
                    and (effective_target or is_discovery)
                ):
                    decision = self._deterministic_next_tool(
                        message=message,
                        target=effective_target,
                        tool_runs=tool_runs,
                        seen_calls=seen_calls,
                        available_tools=available_tool_names,
                    )
                    if decision is None:
                        break

                action = str(decision.get("action") or "final_answer")
                thought = str(decision.get("thought") or "").strip()
                if thought:
                    await self._emit("agent_thought", {"step": step, "thought": thought})

                if action == "start_mission":
                    m_target = str(decision.get("target") or effective_target).strip()
                    if m_target:
                        self.last_detected_target = m_target
                        cmd_type = detect_command_type(message)
                        reply = f"Target `{m_target}` selected for a full background mission ({cmd_type}). Starting now."
                        self.history.append({"role": "assistant", "content": reply})
                        return ChatTurnResult(
                            reply=reply,
                            intent="start_mission",
                            detected_target=m_target,
                            detected_cidrs=cidrs,
                            detected_hosts=hosts or [m_target],
                            detected_urls=urls,
                            should_start_mission=True,
                            tool_runs=[r.to_dict() for r in tool_runs],
                        )

                if action == "final_answer":
                    # Before stopping, if we ran nmap and found HTTP/SMB ports we haven't probed yet,
                    # let deterministic pivot run at least one follow-up probe if budget allows.
                    if step < self.max_iterations and len(tool_runs) <= 2 and effective_target:
                        pivot = self._deterministic_next_tool(
                            message=message,
                            target=effective_target,
                            tool_runs=tool_runs,
                            seen_calls=seen_calls,
                            available_tools=available_tool_names,
                        )
                        if pivot is not None and pivot["tool"] in ("nmap", "http_probe", "nuclei", "netexec", "testssl"):
                            decision = pivot
                            action = "call_tool"
                        else:
                            final_llm_report = str(decision.get("final_report") or "").strip()
                            break
                    else:
                        final_llm_report = str(decision.get("final_report") or "").strip()
                        break

                if action == "call_tool":
                    tool_name = str(decision.get("tool") or "").strip().lower()
                    tool_target = str(decision.get("target") or effective_target or "local-lan").strip()
                    raw_args = decision.get("args") or []
                    tool_args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []

                    # If LLM picked an unknown/unavailable tool or repeated an identical call, fall back deterministically
                    key = self._call_key(tool_name, tool_target, tool_args)
                    if not tool_name or key in seen_calls:
                        fallback = self._deterministic_next_tool(
                            message=message,
                            target=effective_target,
                            tool_runs=tool_runs,
                            seen_calls=seen_calls,
                            available_tools=available_tool_names,
                        )
                        if fallback is None:
                            break
                        tool_name = fallback["tool"]
                        tool_target = fallback["target"]
                        tool_args = fallback["args"]
                        key = self._call_key(tool_name, tool_target, tool_args)

                    seen_calls.add(key)

                    # Auto-highlight target in UI if a concrete IP/URL was targeted
                    if tool_target and tool_target != "local-lan":
                        if not effective_target:
                            effective_target = tool_target
                        self.last_detected_target = effective_target
                        await self._emit("target_detected", {"target": effective_target})

                    rationale_str = str(decision.get("rationale") or thought)
                    self.active_phase = "EXECUTING_TOOL"
                    self.active_tool = tool_name
                    prev_rt = self.tool_runtime_state.get(tool_name, {})
                    self.tool_runtime_state[tool_name] = {
                        **prev_rt,
                        "status": "RUNNING",
                        "active_detail": f"Running on {tool_target}: {rationale_str or ' '.join(tool_args)}".strip(),
                        "last_target": tool_target,
                    }
                    running_plan = self._build_dynamic_plan(
                        message=message,
                        target=effective_target,
                        tool_runs=tool_runs,
                        seen_calls=seen_calls,
                        available_tools=available_tool_names,
                        running_step={
                            "step": step,
                            "tool": tool_name,
                            "target": tool_target,
                            "args": tool_args,
                            "rationale": rationale_str,
                        },
                    )
                    await self._emit("plan_updated", {"plan": running_plan, "target": effective_target})
                    await self._emit(
                        "activity_update",
                        {
                            "phase": "EXECUTING_TOOL",
                            "status": "RUNNING",
                            "step_num": step,
                            "tool": tool_name,
                            "detail": f"Step {step}: Running {tool_name} {' '.join(tool_args)} against {tool_target}...".strip(),
                        },
                    )
                    await self._emit(
                        "chat_tool_start",
                        {
                            "step": step,
                            "tool": tool_name,
                            "target": tool_target,
                            "args": tool_args,
                            "rationale": rationale_str,
                        },
                    )
                    if self.event_logger:
                        self.event_logger.info(
                            EventCategory.TOOL,
                            "CHAT_AGENT_TOOL_START",
                            f"Chat agent step {step}: running {tool_name} on {tool_target}",
                            component="chat_agent",
                            details={"step": step, "tool": tool_name, "target": tool_target, "args": tool_args},
                        )

                    rec = await self._execute_tool(
                        step=step,
                        tool=tool_name,
                        target=tool_target,
                        args=tool_args,
                        scope_guard=scope_guard,
                    )
                    tool_runs.append(rec)
                    self.active_tool = ""
                    is_err = bool(rec.exit_code != 0 and rec.error_kind)
                    self.tool_runtime_state[rec.tool] = {
                        "status": "ERROR" if is_err else "DONE",
                        "active_detail": "",
                        "last_target": rec.target,
                        "last_summary": rec.summary,
                        "last_duration_s": round(rec.duration_s, 2),
                        "run_count": int(prev_rt.get("run_count", 0)) + 1,
                    }

                    await self._emit("chat_tool_result", rec.to_dict())
                    self.dossier.record_tool_run(rec.to_dict())
                    await self._emit("dossier_updated", self.dossier.build_snapshot())
                    if (
                        self.profile_library is not None
                        and rec.target
                        and rec.target not in ("local-lan", "unknown")
                        and not is_bounty_portal_url(rec.target)
                    ):
                        updated_prof = self.profile_library.record_increment(
                            rec.target,
                            mission_id="chat",
                            tool_name=rec.tool,
                            summary=rec.summary,
                            ports=list(rec.discovered_ports or []),
                            endpoints=list(rec.discovered_endpoints or []),
                            candidate_findings=list(rec.candidate_findings or []),
                            kind="url" if rec.target.startswith(("http://", "https://")) else "host",
                        )
                        await self._emit(
                            "profile_library_updated",
                            {
                                "slug": updated_prof["slug"],
                                "target": updated_prof["target"],
                                "last_updated": updated_prof["last_updated"],
                            },
                        )
                    updated_plan = self._build_dynamic_plan(
                        message=message,
                        target=effective_target,
                        tool_runs=tool_runs,
                        seen_calls=seen_calls,
                        available_tools=available_tool_names,
                    )
                    await self._emit("plan_updated", {"plan": updated_plan, "target": effective_target})
                    if self.event_logger:
                        self.event_logger.info(
                            EventCategory.TOOL,
                            "CHAT_AGENT_TOOL_DONE",
                            f"Chat agent step {step}: {rec.summary}",
                            component="chat_agent",
                            details={
                                "step": step,
                                "tool": rec.tool,
                                "target": rec.target,
                                "exit_code": rec.exit_code,
                                "duration_s": round(rec.duration_s, 2),
                                "ports_found": len(rec.discovered_ports),
                                "findings_found": len(rec.candidate_findings),
                                "error_kind": rec.error_kind,
                            },
                        )

                    # If this was a pure LAN discovery request, 1 tool (lan_discovery) is sufficient
                    if is_discovery and tool_name == "lan_discovery":
                        break

            # Synthesize final evidence-backed report
            self.active_phase = "REPORTING"
            self.active_tool = ""
            await self._emit(
                "activity_update",
                {
                    "phase": "REPORTING",
                    "status": "RUNNING",
                    "step_num": len(tool_runs),
                    "detail": f"Synthesizing findings from {len(tool_runs)} tool run(s)...",
                },
            )
            if final_llm_report and len(tool_runs) > 0 and not self.router.is_refusal(final_llm_report):
                reply = final_llm_report
            elif tool_runs:
                reply = await self._synthesize_final_report(
                    message=message,
                    target=effective_target or self.last_detected_target,
                    tool_runs=tool_runs,
                )
            else:
                reply = await self._answer_info_question(message, ctx)

            all_findings = [f for r in tool_runs for f in r.candidate_findings]
            intent = "discovery" if is_discovery else ("investigation" if tool_runs else "question")
            self.history.append({"role": "assistant", "content": reply})

            return ChatTurnResult(
                reply=reply,
                intent=intent,
                detected_target=effective_target or self.last_detected_target,
                detected_cidrs=cidrs,
                detected_hosts=hosts,
                detected_urls=urls,
                tool_runs=[r.to_dict() for r in tool_runs],
                findings=all_findings,
            )
        finally:
            profile_commit_target = effective_target or self.last_detected_target
            if (
                self.profile_library is not None
                and tool_runs
                and profile_commit_target
                and not is_bounty_portal_url(profile_commit_target)
            ):
                await asyncio.to_thread(
                    self.profile_library.commit_session_profile,
                    profile_commit_target,
                    reason=f"end of chat investigation ({len(tool_runs)} tool runs)",
                )
            self.is_running = False
            self.active_tool = ""
            self.active_phase = "IDLE"

    async def _answer_info_question(
        self,
        message: str,
        ctx: dict[str, Any],
        *,
        mode: str = "question",
        bounty_doc: dict[str, Any] | None = None,
    ) -> str:
        fallback_reply = self._deterministic_qa_fallback(message, ctx, mode=mode, bounty_doc=bounty_doc)
        if self.router is None:
            return fallback_reply
        try:
            mode_guidance = (
                "The operator's request is somewhat ambiguous or open-ended. Do NOT assume they want to launch a scan yet. "
                "Briefly acknowledge what they mentioned, give any helpful capability/context facts, and ask 1 crisp clarifying "
                "question offering concrete next options (e.g., update a bounty brief with `/update-bounty-document`, inspect rules, "
                "or start an assessment)."
                if mode == "clarify"
                else (
                    "Answer the operator's question directly, thoughtfully, and accurately using ONLY the live host, skills, "
                    "tools, vault bounties, session capabilities, and policy facts provided below. Never invent tools, endpoints, "
                    "or capabilities that RedLoom does not have (for example, be honest that RedLoom cannot automatically open "
                    "external Gmail inboxes for OTP codes, and recommend importing an authenticated browser session via the "
                    "Sessions menu when needed)."
                )
            )
            bounty_ctx = ""
            if bounty_doc is not None:
                bounty_ctx = (
                    f"\n\nREFERENCED VAULT BOUNTY BRIEF ({bounty_doc.get('bounty_id', '')}):\n"
                    f"{str(bounty_doc.get('markdown') or '')[:6000]}"
                )
            resp = await self.router.chat(
                role="orchestrator",
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are RedLoom, a smart interactive local penetration testing and security assessment copilot.\n"
                            f"{mode_guidance}\n"
                            "Use clean, concise Markdown formatting."
                        ),
                    },
                    {
                        "role": "system",
                        "content": f"LIVE HARNESS, SKILLS & HOST CONTEXT:\n{json.dumps(ctx, indent=2)}{bounty_ctx}",
                    },
                    *self.history[-6:],
                ],
                temperature=0.2,
                max_tokens=900,
            )
            text = (resp.content or "").strip()
            if text and not self.router.is_refusal(text):
                return text
        except Exception:
            pass
        return fallback_reply

    @staticmethod
    def _deterministic_qa_fallback(
        message: str,
        ctx: dict[str, Any],
        *,
        mode: str = "question",
        bounty_doc: dict[str, Any] | None = None,
    ) -> str:
        if mode == "clarify" and bounty_doc is not None:
            bid = str(bounty_doc.get("bounty_id") or "").upper()
            prog = str(bounty_doc.get("program_name") or bid)
            return (
                f"I see you mentioned **`{bid}`** (**{prog}**), and I don't want to assume the wrong action.\n\n"
                f"What would you like me to do?\n"
                f"- **Update the brief:** say e.g. `/update-bounty-document {bid} <new details>` (or *\"Add information in {bid} that...\"*)\n"
                f"- **Inspect / ask about it:** say e.g. *\"Summarize {bid}\"* or ask a specific question about its rules/accounts\n"
                f"- **Launch a pen-test:** say e.g. *\"Earn the bounty reward for {bid}\"*"
            )
        h = ctx["host"]
        t = ctx["tools"]
        net = ctx["network"]
        llm = ctx["llm"]
        return (
            f"**Host:** {h['os']} | {h['cpu_count']} CPUs | RAM: {h['ram']['available_gb']}/{h['ram']['total_gb']} GB ({h['ram']['state']}) | "
            f"Docker ready: {h['docker_ready']} | Kali image: {h['kali_image_present']} | WiFi monitor: {h['wifi_monitor_capable']}\n"
            f"**Network:** WiFi SSID: {net.get('wifi_ssid') or 'N/A'} | Subnets: {', '.join(net.get('local_subnets') or []) or 'None'}\n"
            f"**Tools:** {t['installed_count']} installed ({', '.join(t['installed'][:15])}{'...' if len(t['installed']) > 15 else ''}), {t['missing_count']} missing ({', '.join(t['missing'][:8])})\n"
            f"**Local LLMs ({llm['base_url']}):** orchestrator=`{llm['roles'].get('orchestrator')}`, utility=`{llm['roles'].get('utility_compactor')}`\n"
            f"**Policy:** Loopback-only UI, zero cloud APIs, hard ScopeGuard allowlist, non-destructive checks only. "
            f"To investigate any target, simply name the IP, subnet, or URL in chat."
        )
