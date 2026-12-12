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


class BuiltinProbeAdapter(ToolAdapter):
    """Shared plumbing for built-in python -m probes emitting the http_probe JSON contract."""

    module = "harness.tools.tier1_surface"
    name = "builtin_probe"
    layer = "general"
    default_risk = RiskLevel.LOW

    def binary_available(self, tools_root: Path | None = None) -> bool:
        return True  # shipped with the harness; runs on the harness interpreter itself.

    def build_command(
        self,
        target: str,
        args: list[str],
        *,
        tools_root: Path | None = None,
        env_overrides: dict[str, str] | None = None,
    ) -> tuple[list[str], dict[str, str]]:
        cmd = [sys.executable, "-m", self.module, *args]
        if target and target not in args:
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
            summary_text=f"{self.name} on {target}: {len(endpoints)} endpoint(s), {len(candidates)} candidate finding(s).",
        )


class SurfaceIntelAdapter(BuiltinProbeAdapter):
    """Angle 1.1: unauthenticated APIs, shadow subdomains (CT logs), origin-IP exposure, BaaS keys."""

    name = "surface_intel"
    aliases = ("ct_logs", "origin_exposure", "baas_mining")
    layer = "surface_exposure"
    default_risk = RiskLevel.LOW


class SideDoorAdapter(BuiltinProbeAdapter):
    """Angle 1.2: side-door portals, aux subdomain sweep, permissive registration, default-cred posture."""

    name = "side_door_probe"
    aliases = ("side_door", "subdomain_sweep")
    layer = "side_door"
    default_risk = RiskLevel.LOW


class ApiExhaustionAdapter(BuiltinProbeAdapter):
    """Angle 1.3: unbounded consumption / API-token exhaustion posture against expensive endpoints."""

    name = "api_exhaustion"
    aliases = ("exhaustion",)
    layer = "api_exhaustion"
    default_risk = RiskLevel.LOW
