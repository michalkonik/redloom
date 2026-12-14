"""Typed manifest-only adapters; execution is owned by the mission runner."""
from harness.adapters.surface import BuiltinProbeAdapter
from harness.models import RiskLevel


class HttpReplayAdapter(BuiltinProbeAdapter):
    name = 'http_replay'
    module = 'harness.tools.http_repeater'
    layer = 'auth_fuzz'
    default_risk = RiskLevel.LOW
    allowed_value_flags = ('--manifest',)
    allowed_bool_flags = ()

    def parse_output(self, **kwargs):
        result = super().parse_output(**kwargs)
        result.error_kind = result.signals.get('error_kind', result.error_kind)
        result.summary_text = f"{self.name}: " + (result.error_kind or f"status={result.signals.get('status', '')}; observation only")
        return result


class PocSandboxAdapter(HttpReplayAdapter):
    name = 'poc_sandbox_exec'
    module = 'harness.tools.poc_sandbox'
    default_risk = RiskLevel.INTRUSIVE
