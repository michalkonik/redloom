"""TASK-18 adapter for the out-of-band (OAST) canary daemon.

Drives ``python -m harness.tools.oast_daemon``, which holds an ``interactsh-client`` session open
and correlates incoming DNS/HTTP interactions against canaries this mission issued.  The adapter
exists so the orchestrator can *decide* an OOB probe like any other layer
(``oast_daemon --mode canary`` to mint a payload, ``--mode poll``/``events`` to collect proof)
instead of treating blind injections as unfalsifiable guesses.

No write consent is auto-granted: this component only talks to the interaction platform.  The
state-changing half of the probe is the injection itself, which goes through http_replay and is
consent-checked there.
"""

from __future__ import annotations

from harness.adapters.surface import BuiltinProbeAdapter
from harness.models import RiskLevel


class OastDaemonAdapter(BuiltinProbeAdapter):
    """Blind-injection proof channel: canary minting + out-of-band callback correlation."""

    module = "harness.tools.oast_daemon"
    name = "oast_daemon"
    aliases = (
        "oast",
        "oob",
        "oob_daemon",
        "interactsh",
        "blind_ssrf_oob",
        "callback_canary",
        "dns_canary",
    )
    layer = "blind_injection"
    default_risk = RiskLevel.LOW
    default_mode = "canary"
    valid_modes = ("canary", "daemon", "poll", "events", "stop")
    mode_aliases = {
        "register": "daemon",
        "listen": "daemon",
        "monitor": "daemon",
        "mint": "canary",
        "issue": "canary",
        "payload": "canary",
        "collect": "poll",
        "harvest": "poll",
        "check": "poll",
        "evidence": "events",
        "history": "events",
        "close": "stop",
        "shutdown": "stop",
    }
    allowed_value_flags = (
        "--mode",
        "--mission-dir",
        "--mission-id",
        "--server",
        "--domain",
        "--hypothesis-id",
        "--endpoint",
        "--param",
        "--payload-type",
        "--canary",
        "--limit",
        "--budget-s",
        "--poll-window-s",
        "--poll-interval-s",
        "--handshake-s",
        "--tools-root",
    )
    allowed_bool_flags = ("--stealth", "--stay", "--stop-when-done")
    # The tool refuses to run without these: callbacks must be attributable to one mission.
    requires_mission_context = True

    def parse_output(self, **kwargs):
        result = super().parse_output(**kwargs)
        signals = result.signals or {}
        err = signals.get("error_kind") or signals.get("reason")
        if not result.error_kind and err and not result.candidate_findings:
            result.error_kind = str(err)
        return result
