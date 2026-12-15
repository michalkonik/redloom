"""Registry mapping every Section 7 tool name and alias to its ToolAdapter.

With `auto_discover=True` the registry additionally registers every known security binary
installed on the host (PATH + ~/.tools) as a GenericCliAdapter, so the planners can always
use all relevant tools accessible on this machine — not just the curated default set.
"""

from __future__ import annotations

from pathlib import Path

from harness.adapters.http_repeater import HttpReplayAdapter, PocSandboxAdapter
from harness.adapters.auth import AuthFuzzAdapter
from harness.adapters.authz import AutorizeEngineAdapter
from harness.adapters.base import GenericCliAdapter, ToolAdapter
from harness.adapters.browser import BrowserCrawlerAdapter
from harness.adapters.code_and_host import (
    DatabaseClientAdapter,
    GitleaksAdapter,
    SemgrepAdapter,
    TrivyAdapter,
)
from harness.adapters.hexstrike import HexStrikeAdapter
from harness.adapters.js_reverse import JsReverseAdapter
from harness.adapters.jwt_adapter import JwtToolAdapter
from harness.adapters.network import NetExecAdapter, NmapAdapter, TestSSLAdapter
from harness.adapters.oast import OastDaemonAdapter
from harness.adapters.race import RaceEngineAdapter
from harness.adapters.schemathesis_adapter import SchemathesisAdapter
from harness.adapters.shannon import ShannonAdapter
from harness.adapters.strix import StrixCtlAdapter
from harness.adapters.surface import ApiExhaustionAdapter, DeepProfilerAdapter, SideDoorAdapter, SurfaceIntelAdapter
from harness.adapters.web import HttpProbeAdapter, NucleiAdapter, ReconWebAdapter, SqlmapAdapter
from harness.adapters.whitebox_audit import WhiteboxAuditAdapter
from harness.adapters.wireless_and_social import (
    SocialPostureAdapter,
    SubHarnessAdapter,
    WifiAdapter,
)
from harness.models import RiskLevel


class AdapterRegistry:
    def __init__(self, *, auto_discover: bool = False, tools_root: Path | str | None = None) -> None:
        self._adapters: dict[str, ToolAdapter] = {}
        self._register_defaults()
        if auto_discover:
            from harness.core.tool_discovery import register_discovered_tools

            self.discovered_tools: list[str] = register_discovered_tools(
                self, Path(tools_root).expanduser() if tools_root else Path("~/.tools")
            )
        else:
            self.discovered_tools = []

    def register(self, adapter: ToolAdapter) -> None:
        self._adapters[adapter.name.lower()] = adapter
        for alias in adapter.aliases:
            self._adapters[alias.lower()] = adapter

    def _register_defaults(self) -> None:
        for adapter in (
            NmapAdapter(),
            TestSSLAdapter(),
            NetExecAdapter(),
            NucleiAdapter(),
            ReconWebAdapter(),
            SqlmapAdapter(),
            HttpProbeAdapter(),
            BrowserCrawlerAdapter(),
            JsReverseAdapter(),
            AuthFuzzAdapter(),
            AutorizeEngineAdapter(),
            HttpReplayAdapter(),
            PocSandboxAdapter(),
            RaceEngineAdapter(),
            OastDaemonAdapter(),
            JwtToolAdapter(),
            SchemathesisAdapter(),
            StrixCtlAdapter(),
            DeepProfilerAdapter(),
            SurfaceIntelAdapter(),
            SideDoorAdapter(),
            ApiExhaustionAdapter(),
            SemgrepAdapter(),
            WhiteboxAuditAdapter(),
            GitleaksAdapter(),
            TrivyAdapter(),
            DatabaseClientAdapter(),
            WifiAdapter(),
            SocialPostureAdapter(),
            ShannonAdapter(),
            SubHarnessAdapter("stride_gpt", "stride_gpt", default_risk=RiskLevel.PASSIVE),
            GenericCliAdapter("routersploit", layer="router", default_risk=RiskLevel.INTRUSIVE, requires_kali=True),
            GenericCliAdapter("binwalk", layer="firmware", default_risk=RiskLevel.PASSIVE, requires_kali=True),
            GenericCliAdapter("emba", layer="firmware", default_risk=RiskLevel.PASSIVE, is_heavy=True),
            GenericCliAdapter("arp-scan", layer="network", default_risk=RiskLevel.LOW, requires_kali=True),
            GenericCliAdapter("avahi-browse", layer="network", default_risk=RiskLevel.PASSIVE, requires_kali=True),
            HexStrikeAdapter(),
            GenericCliAdapter("promptfoo", layer="llm_target", default_risk=RiskLevel.LOW),
            GenericCliAdapter("garak", layer="llm_target", default_risk=RiskLevel.INTRUSIVE),
        ):
            self.register(adapter)

    def get(self, tool_name: str) -> ToolAdapter:
        key = tool_name.strip().lower()
        if key in self._adapters:
            return self._adapters[key]
        return GenericCliAdapter(key)

    def list_tools(self) -> list[str]:
        return sorted(self._adapters.keys())
