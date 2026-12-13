"""Strix orchestration adapter: long-running external agentic scans behind the 120 s tool contract.

Drives `python -m harness.tools.strixctl` (fast one-shot control calls). The actual Strix scan
(strix.ai — open-source multi-agent pentester, Docker sandbox) runs detached; the planner polls
it with status/collect hypotheses on later iterations and ingests PoC-backed findings as
TIER_A `strix_poc_validated` candidates. Graceful degradation: when strix is not installed or
docker is down, start returns a `strix_skipped` signal and the loop moves on.
"""

from __future__ import annotations

import os
from pathlib import Path

from harness.adapters.surface import BuiltinProbeAdapter
from harness.models import RiskLevel


class StrixCtlAdapter(BuiltinProbeAdapter):
    """Deep-exploitation lane: hand a lead (or a stalled area) to a detached Strix agent team.

    Tiers: start (MEDIUM — the scan actively attacks the target with its own browser/proxy)
    -> status/stop (LOW, file reads) -> collect (LOW). One concurrent run per origin.
    """

    module = "harness.tools.strixctl"
    name = "strixctl"
    aliases = ("strix", "deep_exploit", "strix_orchestration")
    layer = "deep_exploit"
    default_risk = RiskLevel.INTRUSIVE

    def binary_available(self, tools_root: Path | None = None) -> bool:
        import shutil

        candidates: list[Path] = []
        env_bin = os.environ.get("BH_STRIX_BIN", "").strip()
        if env_bin:
            candidates.append(Path(env_bin).expanduser())
        root = Path(tools_root).expanduser() if tools_root else Path("~/.tools").expanduser()
        candidates.extend(
            [
                root / "venvs" / "strix" / "bin" / "strix",
                Path("~/.venvs/strix/bin/strix").expanduser(),
            ]
        )
        if any(p.exists() for p in candidates):
            return True
        return bool(shutil.which("strix"))
