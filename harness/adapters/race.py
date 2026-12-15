"""TASK-16 HTTP/2 single-packet race adapter.

Drives `python -m harness.tools.race_engine` (built-in, no external binary): opens N parallel
streams on one H2 connection (or an H1.1 parallel-last-byte pool), sends every request up to its
final byte, then flushes the withheld last bytes as a single TCP segment to maximise the odds the
server begins processing them in the same scheduling window.  The oracle is a before/after GET
read-back state diff (applications > 1), never response-status heuristics, so a guarded endpoint
that serialises correctly yields zero false positives.

Writes are gated by the shared EgressPolicy/RequestBroker inherited from http_repeater when the
run is HTTP-replay enabled; ``--allow-write`` (plus program+mission write consent) is required to
send the state-changing burst.  Read-back GETs are observation-only.
"""

from __future__ import annotations

from harness.adapters.surface import BuiltinProbeAdapter
from harness.models import RiskLevel


class RaceEngineAdapter(BuiltinProbeAdapter):
    """Single-packet HTTP/2 (and H1.1 fallback) race-condition engine."""

    module = "harness.tools.race_engine"
    name = "race_engine"
    aliases = ("race", "single_packet_race", "http2_race", "race_condition", "turbo_intruder", "h2c_race")
    layer = "race"
    default_risk = RiskLevel.LOW
    default_mode = "run"
    valid_modes = ("run", "status", "recheck")
    mode_aliases = {
        "burst": "run",
        "attack": "run",
        "single_packet": "run",
        "double_spend": "run",
        "double_redeem": "run",
        "history": "status",
        "summary": "status",
        "report": "status",
        "retry": "recheck",
        "confirm": "recheck",
    }
    allowed_value_flags = (
        "--mode",
        "--n",
        "--protocol",
        "--scheme",
        "--method",
        "--endpoints",
        "--read-path",
        "--read-field",
        "--data",
        "--auth-slot",
        "--budget-s",
        "--max-requests",
        "--kill-error-rate",
        "--mission-dir",
        "--mission-id",
    )
    allowed_bool_flags = ("--allow-write", "--stealth", "--idempotency-key", "--probe-idempotency")
    requires_mission_context = True
    auto_grant_write = True

    def parse_output(self, **kwargs):
        result = super().parse_output(**kwargs)
        signals = result.signals or {}
        # Preserve a structured engine error so the runner records the reason (never a silent 0).
        err = signals.get("error_kind") or signals.get("reason")
        if not result.error_kind and err and not result.candidate_findings:
            result.error_kind = str(err)
        if not result.candidate_findings:
            won = [e for e in (signals.get("per_endpoint") or []) if isinstance(e, dict) and e.get("race_won")]
            if won:
                result.summary_text = (
                    f"{self.name} on {result.target}: {len(won)} endpoint(s) showed a race (state diff) "
                    f"but were not confirmed as findings."
                )
        return result
