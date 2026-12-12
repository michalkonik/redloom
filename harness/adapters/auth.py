"""Tier-2 authenticated logic-abuse adapter (Angle 2.1: BOLA / mass assignment / checkout tampering).

Drives `python -m harness.tools.tier2_auth` (built-in, no external binary). The four tool
modes share one 0600 identity state file per origin, so bootstrap runs first and later
tries (BOLA oracle, mass assignment, logic abuse) reuse the acquired identities across the
harness's one-shot tool processes.
"""

from __future__ import annotations

from harness.adapters.surface import BuiltinProbeAdapter
from harness.models import RiskLevel


class AuthFuzzAdapter(BuiltinProbeAdapter):
    """Angle 2.1: authenticated logic abuse — identity bootstrap, BOLA differential oracle,
    mass assignment with read-back, coupon/checkout tampering. Write modes are INTRUSIVE
    tiers in the planner so the ScopeGuard gates them; the oracle itself is GET-only/LOW."""

    module = "harness.tools.tier2_auth"
    name = "auth_fuzz"
    aliases = ("auth_bootstrap", "bola", "mass_assign", "logic_abuse", "tier2_auth")
    layer = "auth_fuzz"
    default_risk = RiskLevel.LOW
