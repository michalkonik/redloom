"""Flexible conversational Operator Chat Agent for bounties-hunter.

Handles free-form operator questions (harness config, installed tools, host hardware,
permissions, local network interfaces, limitations), local LAN/WiFi device discovery,
automatic target extraction from natural language, and launching or steering missions.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from harness.config import HarnessConfig
from harness.core.host_doctor import HostDoctor
from harness.core.planner import detect_command_type
from harness.core.resource_guard import ResourceGuard
from harness.llm.router import LlamaSwapRouter


URL_RE = re.compile(r"https?://[^\s<>\"'`,;]+", re.IGNORECASE)
CIDR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|dev|app|local|internal|lan|home|arpa|ai|co|pl|eu|uk|de)\b", re.IGNORECASE)

DISCOVERY_HINTS = (
    "list all the devices",
    "list devices",
    "devices on the current",
    "devices on my",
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
    "can you",
    "what can you",
    "help",
    "status",
)

ACTION_VERBS = (
    "pen-test",
    "pentest",
    "assess",
    "scan",
    "audit",
    "test ",
    "check ",
    "target ",
    "probe ",
    "find a way",
    "find vulnerabilities",
    "/pen-test-",
)


@dataclass
class ChatTurnResult:
    reply: str
    intent: str  # question | discovery | start_mission | steer_mission
    detected_target: str = ""
    detected_cidrs: list[str] = field(default_factory=list)
    detected_hosts: list[str] = field(default_factory=list)
    detected_urls: list[str] = field(default_factory=list)
    should_start_mission: bool = False
    should_steer_mission: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)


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
    domains = [d for d in DOMAIN_RE.findall(text) if not any(d in u for u in urls)]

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
    """Read-only inspection of host network interfaces, active WiFi SSID, default route, and ARP neighbors."""
    info: dict[str, Any] = {
        "interfaces": [],
        "wifi_ssid": "",
        "local_subnets": [],
        "neighbors": [],
    }

    # Active interfaces & IPv4 CIDRs
    if shutil.which("ip"):
        try:
            out = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, timeout=5, check=False).stdout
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

        # Kernel ARP/neighbor cache (instant, passive, zero-risk)
        try:
            neigh = subprocess.run(["ip", "-4", "neigh", "show"], capture_output=True, text=True, timeout=5, check=False).stdout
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

    # Active WiFi SSID (read-only)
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
    """Conversational front-end agent that answers questions, discovers local devices, and launches/steers missions."""

    def __init__(
        self,
        *,
        config: HarnessConfig,
        router: LlamaSwapRouter,
        resource_guard: ResourceGuard,
        tools_root: Path,
    ) -> None:
        self.config = config
        self.router = router
        self.resource_guard = resource_guard
        self.doctor = HostDoctor(tools_root=tools_root)
        self.history: list[dict[str, str]] = []
        self.last_detected_target: str = ""

    def _gather_live_context(self, active_mission: dict[str, Any] | None = None) -> dict[str, Any]:
        mem = self.resource_guard.sample_memory()
        diag = self.doctor.diagnose(extra_llm_endpoints=[self.router.config.base_url])
        net = inspect_local_network()
        installed_tools = [t["name"] for t in diag.tools if t["installed"]]
        missing_tools = [t["name"] for t in diag.tools if not t["installed"]]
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
                "base_url": self.router.config.base_url,
                "roles": self.router.role_assignments,
                "single_model_mode": self.router.single_model_mode,
                "available_models": [m["id"] for m in self.router.get_cached_models()],
            },
            "tools": {
                "installed_count": len(installed_tools),
                "installed": installed_tools,
                "missing_count": len(missing_tools),
                "missing": missing_tools,
            },
            "policy_and_limitations": {
                "loopback_only_ui": f"http://{self.config.server.host}:{self.config.server.port}",
                "zero_cloud_llm": True,
                "non_destructive_only": True,
                "third_party_platforms_probing": "Blocked (ToS-compliant local/DNS/OSINT posture checks only)",
                "autonomy_modes": ["interactive", "semi-autonomous", "autonomous"],
                "docker_mem_limit": self.config.runner.docker_mem_limit,
            },
            "active_mission": active_mission,
        }

    def _classify_intent(self, message: str, has_active_mission: bool) -> tuple[str, str, list[str], list[str], list[str]]:
        low = message.strip().lower()
        target, cidrs, hosts, urls = extract_target_from_text(message)

        # 1. Explicit local LAN/WiFi device discovery request (no specific single host given yet)
        if any(h in low for h in DISCOVERY_HINTS) and not target:
            return "discovery", "", [], [], []

        # 2. Pure question about harness/host/tools/config/permissions/network (no target to attack)
        is_question = message.strip().endswith("?") or any(h in low for h in INFO_QUESTION_HINTS)
        has_action = any(v in low for v in ACTION_VERBS)

        if target and (has_action or low.startswith("/pen-test") or not is_question):
            if has_active_mission and target == self.last_detected_target:
                return "steer_mission", target, cidrs, hosts, urls
            return "start_mission", target, cidrs, hosts, urls

        if is_question and not has_action:
            return "question", target, cidrs, hosts, urls

        if has_active_mission:
            return "steer_mission", target, cidrs, hosts, urls

        return "question", target, cidrs, hosts, urls

    async def _run_lan_discovery(self) -> tuple[str, str, list[str]]:
        """Discover devices on the current LAN/WiFi network using local ARP cache + optional quick nmap -sn."""
        net = inspect_local_network()
        subnets = net.get("local_subnets") or []
        primary_subnet = subnets[0] if subnets else ""
        neighbors = list(net.get("neighbors") or [])

        # If kali-run or host nmap is available and we have a private /24 subnet, run a fast ping/ARP sweep
        nmap_hosts: list[dict[str, str]] = []
        if primary_subnet:
            nmap_bin = shutil.which("nmap")
            kali_run = self.doctor.tools_root / "bin" / "kali-run"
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
                    out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=20.0)
                    out_text = out_b.decode("utf-8", errors="replace")
                    cur_ip = ""
                    cur_name = ""
                    for line in out_text.splitlines():
                        m_host = re.search(r"Nmap scan report for\s+(?:([^\s(]+)\s+\()?((?:\d{1,3}\.){3}\d{1,3})\)?", line)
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

        # Merge nmap_hosts + kernel ARP neighbors by IP
        by_ip: dict[str, dict[str, str]] = {}
        for n in neighbors:
            by_ip[n["ip"]] = {"ip": n["ip"], "hostname": "", "mac": n.get("mac", ""), "state": n.get("state", "")}
        for h in nmap_hosts:
            existing = by_ip.get(h["ip"], {"ip": h["ip"], "hostname": "", "mac": "", "state": "UP"})
            if h.get("hostname"):
                existing["hostname"] = h["hostname"]
            if h.get("mac"):
                existing["mac"] = h["mac"]
            existing["state"] = "UP"
            by_ip[h["ip"]] = existing

        lines = [
            f"Local network discovery complete.",
            f"- **Active WiFi SSID:** {net.get('wifi_ssid') or 'Not detected / Wired LAN'}",
            f"- **Local Subnet(s):** {', '.join(subnets) or 'None detected'}",
            f"- **Devices Found ({len(by_ip)}):**",
        ]
        if not by_ip:
            lines.append("  No active neighbor devices found in ARP cache or ping sweep.")
        else:
            for ip in sorted(by_ip.keys(), key=lambda x: tuple(int(p) for p in x.split("."))):
                d = by_ip[ip]
                host_str = f" ({d['hostname']})" if d.get("hostname") else ""
                mac_str = f" — MAC: {d['mac']}" if d.get("mac") else ""
                lines.append(f"  - `{ip}`{host_str}{mac_str} [{d.get('state', 'UP')}]")
        lines.append("\nReply with the specific IP (for example: `Assess device 192.168.0.1`) and I will target only that device.")
        return "\n".join(lines), primary_subnet, subnets

    async def handle_message(
        self,
        message: str,
        *,
        active_mission: dict[str, Any] | None = None,
    ) -> ChatTurnResult:
        has_active = bool(active_mission and active_mission.get("status") not in ("COMPLETE", "STOPPED", "FAILED"))
        intent, target, cidrs, hosts, urls = self._classify_intent(message, has_active)
        self.history.append({"role": "user", "content": message})
        self.history = self.history[-12:]

        # 1. Local LAN/WiFi device discovery
        if intent == "discovery":
            reply, subnet, subnets = await self._run_lan_discovery()
            if subnet:
                self.last_detected_target = subnet
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(
                reply=reply,
                intent="discovery",
                detected_target=subnet,
                detected_cidrs=subnets,
            )

        # 2. Start a new mission directly from natural language
        if intent == "start_mission" and target:
            self.last_detected_target = target
            cmd_type = detect_command_type(message)
            reply = (
                f"Target detected from your message: `{target}` (workflow: `{cmd_type}`). "
                f"Starting security assessment now — you can ask questions, switch autonomy mode, or steer at any time."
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
                metadata={"command_type": cmd_type},
            )

        # 3. Steer an active mission
        if intent == "steer_mission":
            reply = f"Received your instruction and injected it into the active mission planner."
            self.history.append({"role": "assistant", "content": reply})
            return ChatTurnResult(
                reply=reply,
                intent="steer_mission",
                detected_target=target or self.last_detected_target,
                should_steer_mission=True,
            )

        # 4. General interactive Q&A about config, tools, host, permissions, network, limitations
        ctx = self._gather_live_context(active_mission=active_mission)
        fallback_reply = self._deterministic_qa_fallback(message, ctx)

        try:
            resp = await self.router.chat(
                role="orchestrator",
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are Bounties Hunter, an interactive local penetration testing and security assessment copilot. "
                            "Answer the operator's question directly, concisely, and accurately using ONLY the live host, config, "
                            "network, tools, and policy facts provided below. Never invent installed tools or IPs. "
                            "If the operator wants to run an assessment, tell them they can simply name the target IP/URL/subnet in chat."
                        ),
                    },
                    {
                        "role": "system",
                        "content": f"LIVE HARNESS & HOST CONTEXT:\n{json.dumps(ctx, indent=2)}",
                    },
                    *self.history[-6:],
                ],
                temperature=0.2,
                max_tokens=900,
            )
            text = (resp.content or "").strip()
            if text and not self.router.is_refusal(text):
                self.history.append({"role": "assistant", "content": text})
                return ChatTurnResult(reply=text, intent="question", detected_target=self.last_detected_target)
        except Exception:
            pass

        self.history.append({"role": "assistant", "content": fallback_reply})
        return ChatTurnResult(reply=fallback_reply, intent="question", detected_target=self.last_detected_target)

    @staticmethod
    def _deterministic_qa_fallback(message: str, ctx: dict[str, Any]) -> str:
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
            f"To start an assessment, mention any target IP, subnet, URL, or ask me to list devices on your current network."
        )
