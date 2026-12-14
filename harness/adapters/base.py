"""Base ToolAdapter abstraction with cgroup-capped execution & error classification."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from harness.models import RiskLevel, StructuredToolResult


SYNTAX_ERR_PATTERNS = (
    re.compile(
        r"unknown flag|unrecognized option|unrecognized arguments?:|invalid option|usage:|flag provided but not defined|invalid value .*? for flag|unknown argument",
        re.IGNORECASE,
    ),
)
# Hard rate-limit / active WAF block patterns (valid even on exit_code=0)
HARD_RATE_LIMIT_PATTERNS = (
    re.compile(
        r"\bhttp(?:/\d(?:\.\d)?)?\s+429\b|status[_ ]code[\":\s]+429\b|too many requests"
        r"|access denied by waf|blocked by firewall|cf-mitigated|x-datadome|captcha-delivery\.com"
        r"|set-cookie:\s*wdctx=",
        re.IGNORECASE,
    ),
)
# Soft rate-limit / WAF patterns (only meaningful when tool exited non-zero)
RATE_LIMIT_PATTERNS = (
    re.compile(r"\b429\b|too many requests|rate limit|waf detected|access denied by waf|cloudflare|blocked by firewall|throttl", re.IGNORECASE),
)
AUTH_REQUIRED_PATTERNS = (
    re.compile(r"\b401\b|\b403\b|unauthorized|authentication required|invalid credentials|access_denied|login required", re.IGNORECASE),
)

# kali-run <inner> --version probe results, cached per harness process.
_KALI_INNER_CACHE: dict[str, bool] = {}


class ToolAdapter(ABC):
    """Normalized wrapper + deterministic parser for one security assessment tool."""

    name: str = "base"
    aliases: tuple[str, ...] = ()
    layer: str = "general"
    default_risk: RiskLevel = RiskLevel.LOW
    is_heavy: bool = False
    requires_kali: bool = False
    binary_name: str = ""

    def resolve_binary(self, tools_root: Path | None = None) -> list[str]:
        """Resolve local binary in ~/.tools/bin, ~/.tools/venvs, PATH, or kali-run."""
        root = (tools_root or Path("~/.tools")).expanduser()
        exe = self.binary_name or self.name

        if self.requires_kali:
            kali_run = root / "bin" / "kali-run"
            if kali_run.exists():
                return [str(kali_run), exe]
            if shutil.which("kali-run"):
                return ["kali-run", exe]

        venv_bin = root / "venvs" / self.name.lower() / "bin" / exe
        if venv_bin.exists():
            return [str(venv_bin)]

        local_bin = root / "bin" / exe
        if local_bin.exists():
            return [str(local_bin)]

        found = shutil.which(exe)
        if found:
            return [found]

        if self.requires_kali:
            return ["kali-run", exe]
        return [exe]

    def binary_available(self, tools_root: Path | None = None) -> bool:
        """True when resolve_binary points at an existing executable. Planners use this to
        stop wasting iterations on tools that are not installed on this host (the exit-127
        TOOL_CRASH class that burned 3/8 iterations in the first live ITC campaign)."""
        cmd = self.resolve_binary(tools_root)
        if not cmd:
            return False
        exe = cmd[0]
        if not (Path(exe).exists() or shutil.which(exe) is not None):
            return False
        # Kali-wrapped tools resolve to ["kali-run", "<exe>"]: the wrapper existing does not
        # mean the inner binary exists, so probe it once (cached) or the gate misses the
        # exact exit-127 class it exists to prevent (reviewer Minor 6).
        if len(cmd) == 2 and Path(exe).name == "kali-run":
            inner = cmd[1]
            cached = _KALI_INNER_CACHE.get(inner)
            if cached is not None:
                return cached
            try:
                probe = subprocess.run([exe, inner, "--version"], capture_output=True, timeout=25)
                ok = probe.returncode == 0
            except Exception:
                ok = False
            _KALI_INNER_CACHE[inner] = ok
            return ok
        return True

    def build_command(
        self,
        target: str,
        args: list[str],
        *,
        tools_root: Path | None = None,
        env_overrides: dict[str, str] | None = None,
    ) -> tuple[list[str], dict[str, str]]:
        """Return (argv, env) ready for subprocess execution."""
        cmd = self.resolve_binary(tools_root) + list(args)
        if target and target not in args:
            cmd.append(target)
        env = dict(os.environ)
        if env_overrides:
            env.update(env_overrides)
        return cmd, env

    def to_stealth_args(self, args: list[str]) -> list[str]:
        """Return a lower-rate/stealth variant of args when WAF/rate-limiting occurs."""
        return list(args)

    @staticmethod
    def classify_error(exit_code: int, stdout: str, stderr: str, timed_out: bool = False) -> str:
        if timed_out:
            return "TIMEOUT"
        combined = f"{stdout}\n{stderr}"
        if exit_code == 0:
            if any(p.search(combined) for p in HARD_RATE_LIMIT_PATTERNS):
                return "RATE_LIMITED"
            return ""
        if any(p.search(combined) for p in RATE_LIMIT_PATTERNS):
            return "RATE_LIMITED"
        if any(p.search(combined) for p in SYNTAX_ERR_PATTERNS):
            return "SYNTAX_ERR"
        if any(p.search(combined) for p in AUTH_REQUIRED_PATTERNS):
            return "AUTH_REQUIRED"
        return "TOOL_CRASH"

    @abstractmethod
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
        """Deterministically parse raw stdout/stderr into a StructuredToolResult."""


class GenericCliAdapter(ToolAdapter):
    """Fallback parser for CLI tools that output line-based diagnostics."""

    def __init__(
        self,
        name: str,
        *,
        layer: str = "general",
        default_risk: RiskLevel = RiskLevel.LOW,
        is_heavy: bool = False,
        requires_kali: bool = False,
        binary_name: str = "",
        aliases: tuple[str, ...] = (),
    ) -> None:
        self.name = name
        self.layer = layer
        self.default_risk = default_risk
        self.is_heavy = is_heavy
        self.requires_kali = requires_kali
        self.binary_name = binary_name or name
        self.aliases = aliases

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
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", stdout, re.IGNORECASE)))
        candidate_findings: list[dict[str, Any]] = []
        for cve in cves:
            candidate_findings.append(
                {
                    "verifier_type": "cve_kev_match",
                    "cve_cwe": cve.upper(),
                    "title": f"{self.name} reported {cve.upper()}",
                    "severity": "HIGH",
                    "affected_asset": target,
                    "proof_summary": f"Deterministic output from {self.name} matched {cve.upper()} on {target}.",
                }
            )
        lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
        return StructuredToolResult(
            tool_name=self.name,
            target=target,
            args=args,
            exit_code=exit_code,
            duration_s=duration_s,
            raw_stdout=stdout,
            raw_stderr=stderr,
            candidate_findings=candidate_findings,
            signals={"line_count": len(lines), "cves": cves},
            error_kind=err_kind,
            summary_text=f"{self.name} completed in {duration_s:.1f}s (rc={exit_code}, lines={len(lines)}, cves={len(cves)})",
        )
