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
    default_mode = "bootstrap"
    valid_modes = ("bootstrap", "bola", "mass_assign", "logic_abuse")
    allowed_value_flags = ("--mode", "--attempt", "--timeout", "--budget-s", "--state-file", "--endpoints",
                           "--escalation-field", "--escalation-value", "--auth-header", "--user-id")
    allowed_bool_flags = ("--stealth", "--allow-write")
    auto_grant_write = True
    mode_aliases = {
        "tier_escalation": "logic_abuse",
        "privilege_escalation": "logic_abuse",
        "priv_esc": "logic_abuse",
        "privesc": "logic_abuse",
        "escalation": "logic_abuse",
        "subscription": "logic_abuse",
        "checkout": "logic_abuse",
        "coupon": "logic_abuse",
        "mass_assignment": "mass_assign",
        "mass": "mass_assign",
        "idor": "bola",
        "idor_check": "bola",
        "auth_diff": "bola",
        "access_control": "bola",
        "login": "bootstrap",
        "init": "bootstrap",
        "session": "bootstrap",
    }
