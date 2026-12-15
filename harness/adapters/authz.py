"""TASK-14 Autorize-style differential authorization adapter.

Drives `python -m harness.tools.autorize_engine` (built-in, no external binary):
dual-account replay matrix (horizontal BOLA, vertical BFLA, anonymous, header/method
overrides, path-normalization mutations, mass assignment with read-back) with a
semantic-diff ALLOW/DENY/PENDING oracle and persisted `authz_matrix` verdicts.

Read replays are LOW risk; ``--allow-write`` (method swaps, mass assignment, canary
seeding) makes the try INTRUSIVE so the ScopeGuard gates it, mirroring auth_fuzz.
"""

from __future__ import annotations

from harness.adapters.surface import BuiltinProbeAdapter
from harness.models import RiskLevel


class AutorizeEngineAdapter(BuiltinProbeAdapter):
    """Dual-account differential authorization engine (BOLA/BFLA/missing-auth/MA)."""

    module = "harness.tools.autorize_engine"
    name = "autorize_engine"
    aliases = ("autorize", "authz_matrix", "dual_account_diff", "bola_matrix", "idor_matrix")
    layer = "auth_fuzz"
    default_risk = RiskLevel.LOW
    default_mode = "run"
    valid_modes = ("run", "status", "recheck")
    mode_aliases = {
        "matrix": "run",
        "replay": "run",
        "diff": "run",
        "pending": "recheck",
        "retry_pending": "recheck",
        "queue": "recheck",
        "summary": "status",
        "report": "status",
    }
    allowed_value_flags = (
        "--mode",
        "--timeout",
        "--budget-s",
        "--rps",
        "--max-requests",
        "--max-templates",
        "--variants",
        "--templates-file",
        "--state-file",
        "--mission-dir",
        "--mission-id",
        "--account-label",
        "--b-label",
        "--canary-value",
    )
    allowed_bool_flags = ("--stealth", "--allow-write")
    requires_mission_context = True
    auto_grant_write = True
