"""Tier-1 attack adapters (2026 AI-agent playbook): always-available built-in Python probes.

Each adapter drives `python -m harness.tools.tier1_surface` (no external binary needed) and
maps to its own planner layer so the coverage matrix treats each documented Tier-1 angle as
a first-class assessment area:

- SurfaceIntelAdapter  -> layer `surface_exposure`  (Angle 1.1: CT logs, origin IP exposure, BaaS keys)
- SideDoorAdapter      -> layer `side_door`         (Angle 1.2: side-door portals, open registration)
- ApiExhaustionAdapter -> layer `api_exhaustion`    (Angle 1.3: unbounded API/token exhaustion)
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from harness.adapters.base import ToolAdapter
from harness.models import RiskLevel, StructuredToolResult


RUNNER_CONTEXT_FLAGS = frozenset({"--mission-dir", "--mission-id", "--tools-root"})


class BuiltinProbeAdapter(ToolAdapter):
    """Shared plumbing for built-in python -m probes emitting the http_probe JSON contract."""

    module = "harness.tools.tier1_surface"
    name = "builtin_probe"
    layer = "general"
    default_risk = RiskLevel.LOW
    default_mode: str = ""
    valid_modes: tuple[str, ...] = ()
    mode_aliases: dict[str, str] = {}
    flag_to_mode: dict[str, str] = {}
    allowed_value_flags: tuple[str, ...] = ("--mode", "--depth", "--attempt", "--timeout", "--hosts-file", "--budget-s", "--endpoints")
    allowed_bool_flags: tuple[str, ...] = ("--stealth",)
    # Probe needs the mission directory/id to wire its evidence transport; the runner injects
    # --mission-dir/--mission-id so the probe never fails INTEGRATION_UNAVAILABLE on its own.
    requires_mission_context: bool = False
    # The runner owns --allow-write and grants it only with scope, program, and mission consent.
    auto_grant_write: bool = False

    def binary_available(self, tools_root: Path | None = None) -> bool:
        return True  # shipped with the harness; runs on the harness interpreter itself.

    def arg_contract(self) -> str:
        """The exact CLI contract this probe accepts, for LLM decision prompts.

        Without this the planner invents flags (`--method`, `--rate-limit-ms`) that the
        sanitizer drops silently, so a decided action silently executes as a weaker one.
        """
        parts: list[str] = []
        modes = self.valid_modes or ((self.default_mode,) if self.default_mode else ())
        if modes:
            parts.append("--mode " + "|".join(modes))
        if self.allowed_value_flags:
            vf = [f for f in self.allowed_value_flags if f != "--mode" and f not in RUNNER_CONTEXT_FLAGS]
            if vf:
                parts.append("flags: " + " ".join(vf))
        switches = [f for f in self.allowed_bool_flags if not self.auto_grant_write or f != "--allow-write"]
        if switches:
            parts.append("switches: " + " ".join(switches))
        parts.append("never pass --url/--target (appended); unlisted flags are dropped")
        return "; ".join(parts)

    def dropped_builtin_args(self, target: str, args: list[str]) -> list[str]:
        """Tokens the sanitizer will discard for this probe (pure; safe for concurrent use)."""
        try:
            clean = self._sanitize_builtin_args(target, args)
        except Exception:
            return []
        dropped: list[str] = []
        for tok in args:
            if tok not in clean:
                dropped.append(str(tok))
        return dropped

    def _sanitize_builtin_args(self, target: str, args: list[str]) -> list[str]:
        """Normalize LLM-invented --mode aliases and strip unsupported CLI flags cleanly."""
        clean: list[str] = []
        has_mode = False
        inferred_mode = ""
        i = 0
        while i < len(args):
            tok = str(args[i]).strip()
            if not tok:
                i += 1
                continue
            low = tok.lower()
            # Map LLM-invented boolean flags like --check-baas-keys -> --mode baas_mining
            if low in self.flag_to_mode:
                inferred_mode = self.flag_to_mode[low]
                i += 1
                continue
            # Strip --url / --target / -u (positional target is appended automatically)
            if low in ("--url", "--target", "-u"):
                i += 2 if (i + 1 < len(args) and not str(args[i + 1]).startswith("-")) else 1
                continue
            if low.startswith(("--url=", "--target=")):
                i += 1
                continue
            if low == "--mode" and i + 1 < len(args):
                raw_mode = str(args[i + 1]).strip().lower().replace("-", "_")
                mapped = self.mode_aliases.get(raw_mode, raw_mode)
                if self.valid_modes and mapped not in self.valid_modes:
                    mapped = self.default_mode or self.valid_modes[0]
                clean.extend(["--mode", mapped])
                has_mode = True
                i += 2
                continue
            if low.startswith("--mode="):
                raw_mode = low.split("=", 1)[1].strip().replace("-", "_")
                mapped = self.mode_aliases.get(raw_mode, raw_mode)
                if self.valid_modes and mapped not in self.valid_modes:
                    mapped = self.default_mode or self.valid_modes[0]
                clean.extend(["--mode", mapped])
                has_mode = True
                i += 1
                continue
            if low in self.allowed_bool_flags:
                if low not in clean:
                    clean.append(low)
                i += 1
                continue
            if low in self.allowed_value_flags and i + 1 < len(args):
                clean.extend([low, str(args[i + 1])])
                i += 2
                continue
            if any(low.startswith(f + "=") for f in self.allowed_value_flags):
                clean.append(tok)
                i += 1
                continue
            # Drop unknown --flags (and their non-flag values) so argparse never exits 2
            if tok.startswith("-"):
                i += 2 if (i + 1 < len(args) and not str(args[i + 1]).startswith("-") and not str(args[i + 1]).startswith("http")) else 1
                continue
            # Skip duplicate positional target tokens (we append target once at the end)
            if target and tok.rstrip("/") == target.rstrip("/"):
                i += 1
                continue
            i += 1

        if not has_mode:
            chosen = inferred_mode or self.default_mode
            if chosen:
                clean = ["--mode", chosen, *clean]
        return clean

    def build_command(
        self,
        target: str,
        args: list[str],
        *,
        tools_root: Path | None = None,
        env_overrides: dict[str, str] | None = None,
    ) -> tuple[list[str], dict[str, str]]:
        clean_args = self._sanitize_builtin_args(target, args)
        cmd = [sys.executable, "-m", self.module, *clean_args]
        if target:
            cmd.append(target)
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
        endpoints: list[str] = []
        params: list[str] = []
        assets: list[dict[str, Any]] = []
        candidates: list[dict[str, Any]] = []
        signals: dict[str, Any] = {}
        try:
            data = json.loads(stdout)
            if isinstance(data, dict):
                endpoints = list(data.get("endpoints") or [])
                params = list(data.get("params") or [])
                assets = list(data.get("assets") or [])
                candidates = list(data.get("candidate_findings") or [])
                signals = dict(data.get("signals") or {})
        except json.JSONDecodeError:
            pass

        # Classify missing-identity / unavailable-auth signals as AUTH_REQUIRED so the
        # orchestrator stops retrying authenticated fuzzers without a session.
        skip_reason = str(signals.get("logic_abuse_skipped") or signals.get("reason") or "").strip().lower()
        auth_mode = str(signals.get("auth_mode") or "").strip().lower()
        if not err_kind and not candidates and not endpoints:
            if (
                skip_reason in ("no_identity", "no_session", "missing_identity", "auth_required", "env_credentials_login_failed", "login_endpoint_unreachable")
                or "login_failed" in skip_reason
                or auth_mode == "unavailable"
            ):
                err_kind = "AUTH_REQUIRED"
            elif signals.get("waf_challenge_detected"):
                err_kind = "RATE_LIMITED"

        if err_kind == "AUTH_REQUIRED" and skip_reason:
            summary_text = f"{self.name} on {target} skipped ({skip_reason}): authenticated session required before running this mode."
        elif signals.get("waf_challenge_detected"):
            summary_text = f"{self.name} on {target} blocked by WAF/anti-bot challenge."
        else:
            summary_text = f"{self.name} on {target}: {len(endpoints)} endpoint(s), {len(candidates)} candidate finding(s)."

        return StructuredToolResult(
            tool_name=self.name,
            target=target,
            args=args,
            exit_code=exit_code,
            duration_s=duration_s,
            raw_stdout=stdout,
            raw_stderr=stderr,
            discovered_assets=assets,
            discovered_endpoints=endpoints,
            discovered_params=params,
            candidate_findings=candidates,
            signals=signals,
            error_kind=err_kind,
            summary_text=summary_text,
        )


class SurfaceIntelAdapter(BuiltinProbeAdapter):
    """Angle 1.1: unauthenticated APIs, shadow subdomains (CT logs), origin-IP exposure, BaaS keys."""

    name = "surface_intel"
    aliases = ("ct_logs", "origin_exposure", "baas_mining")
    layer = "surface_exposure"
    default_risk = RiskLevel.LOW
    default_mode = "ct_logs"
    valid_modes = ("ct_logs", "origin_exposure", "subdomain_sweep", "baas_mining", "side_door", "exhaustion")
    mode_aliases = {
        "origin_bypass": "origin_exposure",
        "origin": "origin_exposure",
        "origin_ip": "origin_exposure",
        "cdn_bypass": "origin_exposure",
        "baas": "baas_mining",
        "baas_keys": "baas_mining",
        "supabase": "baas_mining",
        "firebase": "baas_mining",
        "ct": "ct_logs",
        "crt": "ct_logs",
        "subdomains": "subdomain_sweep",
        "subdomain": "subdomain_sweep",
    }
    flag_to_mode = {
        "--check-baas-keys": "baas_mining",
        "--baas": "baas_mining",
        "--check-origin-ip": "origin_exposure",
        "--origin-bypass": "origin_exposure",
        "--ct-logs": "ct_logs",
    }


class SideDoorAdapter(BuiltinProbeAdapter):
    """Angle 1.2: side-door portals, aux subdomain sweep, permissive registration, default-cred posture."""

    name = "side_door_probe"
    aliases = ("side_door", "subdomain_sweep")
    layer = "side_door"
    default_risk = RiskLevel.LOW
    default_mode = "side_door"
    valid_modes = ("side_door", "subdomain_sweep", "ct_logs", "origin_exposure", "baas_mining", "exhaustion")
    mode_aliases = SurfaceIntelAdapter.mode_aliases


class ApiExhaustionAdapter(BuiltinProbeAdapter):
    """Angle 1.3: unbounded consumption / API-token exhaustion posture against expensive endpoints."""

    name = "api_exhaustion"
    aliases = ("exhaustion",)
    layer = "api_exhaustion"
    default_risk = RiskLevel.LOW
    default_mode = "exhaustion"
    valid_modes = ("exhaustion", "side_door", "ct_logs", "origin_exposure", "subdomain_sweep", "baas_mining")
    mode_aliases = SurfaceIntelAdapter.mode_aliases


class DeepProfilerAdapter(BuiltinProbeAdapter):
    """Specialized Phase-0 Deep Target Profiling & OSV.dev Known-CVE Lookup Harness."""

    module = "harness.tools.deep_profiler"
    name = "deep_profiler"
    aliases = ("profiler_harness", "stack_profiler", "cve_profiler")
    layer = "profiling"
    default_risk = RiskLevel.PASSIVE
    default_mode = ""
    valid_modes = ()
    allowed_value_flags = ("--timeout",)
    allowed_bool_flags = ("--no-cve-lookup",)
