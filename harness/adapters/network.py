"""Network, LAN/WAN, IPv4/IPv6, TLS, and SMB/share tool adapters."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

from harness.adapters.base import ToolAdapter
from harness.models import RiskLevel, StructuredToolResult


HIGH_RISK_EXPOSED_PORTS: dict[int, tuple[str, str]] = {
    23: ("Telnet cleartext admin port exposed", "HIGH"),
    445: ("SMB service exposed", "MEDIUM"),
    3306: ("MySQL database port exposed", "HIGH"),
    3389: ("RDP remote desktop port exposed", "MEDIUM"),
    5432: ("PostgreSQL database port exposed", "HIGH"),
    5555: ("Android ADB debug port exposed", "CRITICAL"),
    6379: ("Redis in-memory DB port exposed", "CRITICAL"),
    27017: ("MongoDB database port exposed", "HIGH"),
}


class NmapAdapter(ToolAdapter):
    name = "nmap"
    layer = "network"
    default_risk = RiskLevel.LOW
    requires_kali = True
    binary_name = "nmap"

    PORT_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+([^\s]+)(?:\s+(.*))?$")
    CVE_RE = re.compile(r"(CVE-\d{4}-\d{4,7})", re.IGNORECASE)

    def to_stealth_args(self, args: list[str]) -> list[str]:
        cleaned = [a for a in args if not a.startswith("-T")]
        return ["-T2", "--max-rate", "50", *cleaned]

    def build_command(
        self,
        target: str,
        args: list[str],
        *,
        tools_root=None,
        env_overrides=None,
    ) -> tuple[list[str], dict[str, str]]:
        """Sanitize conflicting or hang-prone nmap flags so scans finish with usable output."""
        import os

        cleaned: list[str] = list(args)
        has_udp = any(a == "-sU" for a in cleaned)
        has_all_ports = any(a == "-p-" for a in cleaned)

        # Never allow -p- combined with -sU (takes hours) or conflicting --top-ports
        if has_udp and has_all_ports:
            cleaned = [a for a in cleaned if a != "-p-"]
            has_all_ports = False
        if has_all_ports and "--top-ports" in cleaned:
            idx = cleaned.index("--top-ports")
            del cleaned[idx : idx + 2]

        # Fast defaults for UDP scans without explicit ports
        if has_udp and not any(a in ("-p", "--top-ports") or a.startswith("-p") for a in cleaned):
            cleaned.extend(["-p", "53,67,68,69,123,137,161,500,1900,5353"])
        if has_udp and "--max-retries" not in cleaned:
            cleaned.extend(["--max-retries", "1"])

        # For full 65535-port TCP sweeps, keep timing aggressive & drop heavy -sC so it won't timeout
        if has_all_ports:
            cleaned = [a for a in cleaned if a != "-sC"]
            if not any(a.startswith("-T") for a in cleaned):
                cleaned.append("-T4")
            if "--max-retries" not in cleaned:
                cleaned.extend(["--max-retries", "1"])

        # Always set --host-timeout so nmap emits partial results cleanly before subprocess kill
        if "--host-timeout" not in cleaned:
            cleaned.extend(["--host-timeout", "65s"])

        # Nmap rejects URL schemes (e.g. "https://example.com" -> "Unable to split netmask");
        # extract the bare hostname/IP when a URL target is supplied.
        nmap_target = target
        if nmap_target and "://" in nmap_target:
            from urllib.parse import urlparse

            parsed_host = urlparse(nmap_target).hostname
            if parsed_host:
                nmap_target = parsed_host

        cmd = self.resolve_binary(tools_root) + cleaned
        if nmap_target and nmap_target not in cleaned and target not in cleaned:
            cmd.append(nmap_target)
        env = dict(os.environ)
        if env_overrides:
            env.update(env_overrides)
        return cmd, env

    def parse_output(
        self,
        *,
        target: str,
        args: list[str],
        exit_code: int,
        duration_s: float,
        stdout: str,
        stderr: str,
        timed_out: bool = False,
    ) -> StructuredToolResult:
        err_kind = self.classify_error(exit_code, stdout, stderr, timed_out=timed_out)
        ports: list[dict[str, Any]] = []
        tech_stack: list[str] = []
        candidates: list[dict[str, Any]] = []

        for line in stdout.splitlines():
            m = self.PORT_RE.match(line.strip())
            if m:
                port_num = int(m.group(1))
                proto = m.group(2)
                service = m.group(3)
                version = (m.group(4) or "").strip()
                ports.append({"port": port_num, "proto": proto, "service": service, "version": version})
                if version:
                    tech_stack.append(f"{service}:{version}")
                else:
                    tech_stack.append(service)
                if port_num in HIGH_RISK_EXPOSED_PORTS:
                    title, sev = HIGH_RISK_EXPOSED_PORTS[port_num]
                    candidates.append(
                        {
                            "verifier_type": "exposed_port_or_service",
                            "title": f"{title} ({port_num}/{proto})",
                            "severity": sev,
                            "affected_asset": f"{target}:{port_num}",
                            "cve_cwe": "CWE-284",
                            "proof_summary": f"nmap verified open port {port_num}/{proto} ({service} {version}) on {target}.",
                            "port": port_num,
                            "service": service,
                        }
                    )

        for cve in sorted(set(self.CVE_RE.findall(stdout))):
            candidates.append(
                {
                    "verifier_type": "cve_kev_match",
                    "cve_cwe": cve.upper(),
                    "title": f"nmap NSE vulnerability match {cve.upper()}",
                    "severity": "HIGH",
                    "affected_asset": target,
                    "proof_summary": f"nmap NSE script matched {cve.upper()} against {target}.",
                }
            )

        assets = []
        if ports:
            # Resolve valid IPv4/IPv6 from target or nmap report line; never put a URL in ip_v6.
            ip_v4 = ""
            ip_v6 = ""
            candidates_ip: list[str] = []
            host_only = urlparse(target).hostname if "://" in target else target
            if host_only:
                candidates_ip.append(host_only.strip("[]"))
            for m_ip in re.finditer(r"Nmap scan report for [^\n]*?\(([^)\s]+)\)", stdout):
                candidates_ip.append(m_ip.group(1).strip("[]"))
            for raw_ip in candidates_ip:
                try:
                    addr = ipaddress.ip_address(raw_ip)
                except ValueError:
                    continue
                if addr.version == 4 and not ip_v4:
                    ip_v4 = str(addr)
                elif addr.version == 6 and not ip_v6:
                    ip_v6 = str(addr)
            assets.append(
                {
                    "type": "host",
                    "identifier": target,
                    "ip_v4": ip_v4,
                    "ip_v6": ip_v6,
                    "ports": ports,
                    "tech_stack": sorted(set(tech_stack)),
                }
            )

        return StructuredToolResult(
            tool_name=self.name,
            target=target,
            args=args,
            exit_code=exit_code,
            duration_s=duration_s,
            raw_stdout=stdout,
            raw_stderr=stderr,
            discovered_assets=assets,
            candidate_findings=candidates,
            signals={"open_ports": len(ports), "ports": [p["port"] for p in ports]},
            error_kind=err_kind,
            summary_text=f"nmap found {len(ports)} open port(s) on {target} in {duration_s:.1f}s.",
        )


class TestSSLAdapter(ToolAdapter):
    name = "testssl"
    aliases = ("testssl.sh",)
    layer = "tls"
    default_risk = RiskLevel.PASSIVE
    requires_kali = True
    binary_name = "testssl"

    ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
    SAFE_LINE_RE = re.compile(r"\bnot\s+offered\b|\bnot\s+vulnerable\b|\(ok\)|\bnot\s+affected\b", re.IGNORECASE)

    WEAK_PATTERNS = (
        (re.compile(r"TLS\s*1\.0\s+offered\b", re.IGNORECASE), "Deprecated TLS 1.0 protocol enabled", "MEDIUM", "CWE-327"),
        (re.compile(r"TLS\s*1\.1\s+offered\b", re.IGNORECASE), "Deprecated TLS 1.1 protocol enabled", "MEDIUM", "CWE-327"),
        (re.compile(r"(?:SSLv3\s+offered\b|POODLE.*?\bVULNERABLE\b)", re.IGNORECASE), "Insecure SSLv3 / POODLE exposure", "HIGH", "CVE-2014-3566"),
        (re.compile(r"Heartbleed.*?\bVULNERABLE\b", re.IGNORECASE), "OpenSSL Heartbleed exposure", "CRITICAL", "CVE-2014-0160"),
        (re.compile(r"(?:expired\s+\d+\s+days|certificate.*?\bexpired\b)", re.IGNORECASE), "Expired TLS certificate", "MEDIUM", "CWE-295"),
    )

    def parse_output(
        self,
        *,
        target: str,
        args: list[str],
        exit_code: int,
        duration_s: float,
        stdout: str,
        stderr: str,
        timed_out: bool = False,
    ) -> StructuredToolResult:
        err_kind = self.classify_error(exit_code, stdout, stderr, timed_out=timed_out)
        candidates: list[dict[str, Any]] = []
        clean_lines = [self.ANSI_RE.sub("", ln) for ln in stdout.splitlines()]
        for pat, title, sev, cwe in self.WEAK_PATTERNS:
            matched_line = ""
            for ln in clean_lines:
                if self.SAFE_LINE_RE.search(ln):
                    continue
                if pat.search(ln):
                    matched_line = ln.strip()
                    break
            if matched_line:
                candidates.append(
                    {
                        "verifier_type": "tls_crypto_weakness",
                        "title": title,
                        "severity": sev,
                        "cve_cwe": cwe,
                        "affected_asset": target,
                        "proof_summary": f"testssl.sh verified '{title}' on {target} ({matched_line[:140]}).",
                    }
                )
        return StructuredToolResult(
            tool_name=self.name,
            target=target,
            args=args,
            exit_code=exit_code,
            duration_s=duration_s,
            raw_stdout=stdout,
            raw_stderr=stderr,
            candidate_findings=candidates,
            signals={"tls_weaknesses": len(candidates)},
            error_kind=err_kind,
            summary_text=f"testssl.sh found {len(candidates)} TLS weakness(es) on {target}.",
        )


class NetExecAdapter(ToolAdapter):
    name = "netexec"
    aliases = ("nxc", "smbmap", "impacket", "bettercap")
    layer = "lan_shares"
    default_risk = RiskLevel.INTRUSIVE
    binary_name = "nxc"

    PWNED_RE = re.compile(r"\(Pwn3d!\)|\[\+\]\s+.*?(?:READ|WRITE|ADMIN)", re.IGNORECASE)
    SIGNING_OFF_RE = re.compile(r"signing:False", re.IGNORECASE)
    VALID_PROTOS = frozenset({"smb", "ssh", "rdp", "winrm", "ldap", "ftp", "vnc", "nfs", "mssql", "psql", "wmi"})

    def build_command(
        self,
        target: str,
        args: list[str],
        *,
        tools_root=None,
        env_overrides=None,
    ) -> tuple[list[str], dict[str, str]]:
        """NetExec requires `nxc <protocol> <target> [flags]` and does not accept `--no-pass`."""
        import os

        raw = list(args)
        proto = "smb"
        if raw and raw[0].lower() in self.VALID_PROTOS:
            proto = raw.pop(0).lower()

        cleaned: list[str] = []
        had_no_pass = False
        for a in raw:
            if a == "--no-pass":
                had_no_pass = True
                continue
            if a == target:
                continue
            cleaned.append(a)

        # For SMB anonymous/null session check, translate --no-pass -> -u "" -p ""
        if proto == "smb" and had_no_pass and "-u" not in cleaned:
            cleaned.extend(["-u", "", "-p", ""])

        cmd = self.resolve_binary(tools_root) + [proto]
        if target:
            cmd.append(target)
        cmd.extend(cleaned)
        env = dict(os.environ)
        if env_overrides:
            env.update(env_overrides)
        return cmd, env

    def parse_output(
        self,
        *,
        target: str,
        args: list[str],
        exit_code: int,
        duration_s: float,
        stdout: str,
        stderr: str,
        timed_out: bool = False,
    ) -> StructuredToolResult:
        err_kind = self.classify_error(exit_code, stdout, stderr, timed_out=timed_out)
        candidates: list[dict[str, Any]] = []
        if self.PWNED_RE.search(stdout):
            candidates.append(
                {
                    "verifier_type": "http_auth_bypass_diff",
                    "tier_hint": "TIER_A",
                    "title": "Authenticated/Default SMB or Administrative Share Access Verified",
                    "severity": "CRITICAL",
                    "cve_cwe": "CWE-287",
                    "affected_asset": target,
                    "proof_summary": f"netexec confirmed privileged/share access on {target}.",
                    "verified_access": True,
                }
            )
        if self.SIGNING_OFF_RE.search(stdout):
            candidates.append(
                {
                    "verifier_type": "exposed_port_or_service",
                    "title": "SMB signing disabled (relay exposure)",
                    "severity": "HIGH",
                    "cve_cwe": "CWE-300",
                    "affected_asset": target,
                    "proof_summary": f"netexec observed signing:False on SMB target {target}.",
                }
            )
        return StructuredToolResult(
            tool_name=self.name,
            target=target,
            args=args,
            exit_code=exit_code,
            duration_s=duration_s,
            raw_stdout=stdout,
            raw_stderr=stderr,
            candidate_findings=candidates,
            signals={"matches": len(candidates)},
            error_kind=err_kind,
            summary_text=f"netexec checked {target} ({len(candidates)} signal(s)).",
        )
