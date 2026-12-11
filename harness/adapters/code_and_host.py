"""Source-code SAST, secrets, container/OS CVE, host posture, and direct DB adapters."""

from __future__ import annotations

import json
import re
from typing import Any

from harness.adapters.base import ToolAdapter
from harness.models import RiskLevel, StructuredToolResult


class SemgrepAdapter(ToolAdapter):
    name = "semgrep"
    layer = "sast"
    default_risk = RiskLevel.PASSIVE
    binary_name = "semgrep"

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
        try:
            data = json.loads(stdout)
            for res in data.get("results", []):
                extra = res.get("extra") or {}
                sev = str(extra.get("severity", "WARNING")).upper()
                mapped = "HIGH" if sev in ("ERROR", "CRITICAL", "HIGH") else "MEDIUM"
                path = str(res.get("path", target))
                line = int((res.get("start") or {}).get("line", 0))
                rule_id = str(res.get("check_id", "semgrep-rule"))
                candidates.append(
                    {
                        "verifier_type": "secret_or_sast_match",
                        "title": f"SAST {rule_id} at {path}:{line}",
                        "severity": mapped,
                        "cve_cwe": str(((extra.get("metadata") or {}).get("cwe") or ["CWE-20"])[0]),
                        "affected_asset": f"{path}:{line}",
                        "rule_id": rule_id,
                        "proof_summary": str(extra.get("message", f"Semgrep matched {rule_id}")),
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
            signals={"sast_findings": len(candidates)},
            error_kind=err_kind,
            summary_text=f"semgrep found {len(candidates)} SAST finding(s) in {target}.",
        )


class GitleaksAdapter(ToolAdapter):
    name = "gitleaks"
    layer = "secrets"
    default_risk = RiskLevel.PASSIVE
    binary_name = "gitleaks"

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
        # Gitleaks uses exit_code == 1 when leaks are found (not a tool crash)
        err_kind = "" if exit_code in (0, 1) and not timed_out else self.classify_error(exit_code, stdout, stderr, timed_out=timed_out)
        candidates: list[dict[str, Any]] = []
        try:
            items = json.loads(stdout)
            if isinstance(items, list):
                for leak in items:
                    rule_id = str(leak.get("RuleID", "secret"))
                    file_p = str(leak.get("File", target))
                    line = int(leak.get("StartLine", 0))
                    # Never echo raw secret values into summaries!
                    candidates.append(
                        {
                            "verifier_type": "secret_or_sast_match",
                            "title": f"Hardcoded secret detected ({rule_id}) in {file_p}:{line}",
                            "severity": "HIGH",
                            "cve_cwe": "CWE-798",
                            "affected_asset": f"{file_p}:{line}",
                            "rule_id": rule_id,
                            "proof_summary": f"gitleaks rule '{rule_id}' matched at {file_p}:{line} (secret redacted).",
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
            signals={"leaks_found": len(candidates)},
            error_kind=err_kind,
            summary_text=f"gitleaks found {len(candidates)} potential secret(s) in {target}.",
        )


class TrivyAdapter(ToolAdapter):
    name = "trivy"
    aliases = ("lynis", "osquery")
    layer = "host_cve"
    default_risk = RiskLevel.PASSIVE
    binary_name = "trivy"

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
        try:
            data = json.loads(stdout)
            for result in data.get("Results", []):
                for vuln in result.get("Vulnerabilities") or []:
                    sev = str(vuln.get("Severity", "MEDIUM")).upper()
                    if sev in ("CRITICAL", "HIGH"):
                        vid = str(vuln.get("VulnerabilityID", ""))
                        pkg = str(vuln.get("PkgName", ""))
                        ver = str(vuln.get("InstalledVersion", ""))
                        candidates.append(
                            {
                                "verifier_type": "cve_kev_match",
                                "title": f"{vid} in {pkg} {ver}",
                                "severity": sev,
                                "cve_cwe": vid,
                                "affected_asset": f"{target}:{pkg}@{ver}",
                                "proof_summary": f"trivy verified {vid} ({sev}) on installed package {pkg} {ver}.",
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
            signals={"high_critical_cves": len(candidates)},
            error_kind=err_kind,
            summary_text=f"trivy found {len(candidates)} High/Critical CVE(s) on {target}.",
        )


class DatabaseClientAdapter(ToolAdapter):
    name = "db_client"
    aliases = ("psql", "mysql", "redis-cli", "sqlite3", "ldapsearch")
    layer = "database"
    default_risk = RiskLevel.INTRUSIVE
    requires_kali = True
    binary_name = "psql"

    DB_PROOF_RE = re.compile(r"(PostgreSQL\s+\d+|MySQL|MariaDB|redis_version:|PONG|SQLite\s+version)", re.IGNORECASE)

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
        m = self.DB_PROOF_RE.search(stdout)
        if exit_code == 0 and m:
            candidates.append(
                {
                    "verifier_type": "db_direct_access",
                    "title": f"Direct Database Access Verified ({m.group(1)})",
                    "severity": "CRITICAL",
                    "cve_cwe": "CWE-306",
                    "affected_asset": target,
                    "db_banner": m.group(1),
                    "proof_summary": f"Direct DB client read version/banner '{m.group(1)}' from {target}.",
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
            signals={"db_access_verified": bool(candidates)},
            error_kind=err_kind,
            summary_text=f"db_client access_verified={bool(candidates)} on {target}.",
        )
