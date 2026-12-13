"""Wireless (WiFi), router/firmware, account takeover posture, and autonomous sub-harness adapters."""

from __future__ import annotations

import json
import re
from typing import Any

from harness.adapters.base import ToolAdapter
from harness.models import RiskLevel, StructuredToolResult


class WifiAdapter(ToolAdapter):
    name = "wifite2"
    aliases = ("hcxdumptool", "hcxtools", "aircrack-ng", "reaver", "bully", "pskracker", "hashcat", "nmcli")
    layer = "wifi"
    default_risk = RiskLevel.INTRUSIVE
    requires_kali = True
    binary_name = "wifite"

    WEAK_WIFI_RE = re.compile(r"(WPS\s+Enabled|WEP|TKIP|PMF:\s*Disabled|Cracked\s+PSK|IP4\.ADDRESS)", re.IGNORECASE)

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
        if "IP4.ADDRESS" in stdout and "connected" in stdout.lower():
            candidates.append(
                {
                    "verifier_type": "wifi_lease_connectivity",
                    "title": f"WiFi association and IP lease verified on SSID '{target}'",
                    "severity": "CRITICAL",
                    "cve_cwe": "CWE-287",
                    "affected_asset": target,
                    "proof_summary": f"NetworkManager confirmed IP lease and connectivity on '{target}'.",
                }
            )
        elif self.WEAK_WIFI_RE.search(stdout):
            m = self.WEAK_WIFI_RE.search(stdout)
            candidates.append(
                {
                    "verifier_type": "account_posture_exposure",
                    "title": f"Weak wireless security configuration ({m.group(1)}) on '{target}'",
                    "severity": "HIGH",
                    "cve_cwe": "CWE-327",
                    "affected_asset": target,
                    "proof_summary": f"Wireless audit detected '{m.group(1)}' on SSID '{target}'.",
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
            signals={"wifi_signals": len(candidates)},
            error_kind=err_kind,
            summary_text=f"wifi tool checked '{target}' ({len(candidates)} signal(s)).",
        )


class SocialPostureAdapter(ToolAdapter):
    """Account takeover resilience adapter: local browser/endpoint check + DNS SPF/DKIM/DMARC + OSINT."""

    name = "dns_email_audit"
    aliases = ("local_browser_audit", "theharvester", "sherlock", "breach_check")
    layer = "account_takeover"
    default_risk = RiskLevel.PASSIVE
    binary_name = "python3"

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
        signals: dict[str, Any] = {}
        try:
            data = json.loads(stdout)
            if isinstance(data, dict):
                signals = data
                for gap in data.get("posture_gaps", []):
                    candidates.append(
                        {
                            "verifier_type": "account_posture_exposure",
                            "title": str(gap.get("title", "Account takeover posture exposure")),
                            "severity": str(gap.get("severity", "HIGH")).upper(),
                            "cve_cwe": str(gap.get("cwe", "CWE-287")),
                            "affected_asset": target,
                            "proof_summary": str(gap.get("proof_summary", "")),
                        }
                    )
        except json.JSONDecodeError:
            pass
        return StructuredToolResult(
            tool_name=self.name,
            target=target,
            args=args,
            exit_code=exit_code,
            duration_s=duration_s,
            raw_stdout=stdout,
            raw_stderr=stderr,
            candidate_findings=candidates,
            signals=signals,
            error_kind=err_kind,
            summary_text=f"account posture audit on {target}: {len(candidates)} exposure(s).",
        )


class SubHarnessAdapter(ToolAdapter):
    """Adapter for LLM-powered autonomous sub-harnesses (Strix, Shannon, STRIDE GPT, Vulnhuntr, HexStrike)."""

    layer = "sub_harness"
    default_risk = RiskLevel.INTRUSIVE
    is_heavy = True

    def __init__(self, name: str, role_key: str, *, default_risk: RiskLevel = RiskLevel.INTRUSIVE) -> None:
        self.name = name
        self.role_key = role_key
        self.binary_name = name
        self.default_risk = default_risk

    def binary_available(self, tools_root=None) -> bool:
        import shutil
        from pathlib import Path

        root = Path(tools_root).expanduser() if tools_root else Path("~/.tools").expanduser()
        hyphen = self.name.replace("_", "-")
        candidates = [
            root / "venvs" / self.name / "bin" / self.name,
            root / "venvs" / hyphen / "bin" / hyphen,
            root / "venvs" / self.name,
            root / "src" / self.name,
            root / "src" / hyphen,
        ]
        if any(p.exists() for p in candidates):
            return True
        return bool(shutil.which(self.name) or shutil.which(hyphen))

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
        endpoints: list[str] = []
        try:
            data = json.loads(stdout)
            if isinstance(data, dict):
                candidates = list(data.get("findings") or data.get("candidate_findings") or [])
                endpoints = list(data.get("endpoints") or [])
        except json.JSONDecodeError:
            pass
        return StructuredToolResult(
            tool_name=self.name,
            target=target,
            args=args,
            exit_code=exit_code,
            duration_s=duration_s,
            raw_stdout=stdout,
            raw_stderr=stderr,
            discovered_endpoints=endpoints,
            candidate_findings=candidates,
            signals={"sub_harness_candidates": len(candidates)},
            error_kind=err_kind,
            summary_text=f"{self.name} completed in {duration_s:.1f}s with {len(candidates)} candidate(s).",
        )
