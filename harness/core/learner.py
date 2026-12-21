"""Try Evaluator & Keep/Discard Learning Ratchet (Karpathy autoresearch loop)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from harness.core.event_log import EventCategory, EventLogger
from harness.core.memory import MissionStore, PlaybookMemoryStore
from harness.core.redaction import redact_cli_args, redact_secrets_in_text
from harness.llm.router import LlamaSwapRouter
from harness.models import (
    FindingTier,
    OutcomeClass,
    RatchetDecision,
    StructuredToolResult,
    VerifiedFinding,
)


@dataclass
class EvaluationReport:
    try_id: int
    outcome_class: OutcomeClass
    info_gain_score: float
    ratchet_decision: RatchetDecision
    lesson_learned: str
    new_signals_count: int
    verified_findings: list[VerifiedFinding]


class LearningRatchet:
    """Deterministically classifies tries, scores info-gain, applies KEEP/DISCARD, and distills lessons."""

    def __init__(
        self,
        store: MissionStore,
        playbook_store: PlaybookMemoryStore | None = None,
        router: LlamaSwapRouter | None = None,
        event_logger: EventLogger | None = None,
    ) -> None:
        self.store = store
        self.playbook_store = playbook_store
        self.router = router
        self.event_logger = event_logger

    @staticmethod
    def classify_outcome(
        result: StructuredToolResult,
        verified_findings: list[VerifiedFinding],
        new_signals_count: int,
    ) -> OutcomeClass:
        if any(f.tier == FindingTier.TIER_A for f in verified_findings):
            return OutcomeClass.PROOF_A
        if any(f.tier == FindingTier.TIER_B for f in verified_findings):
            return OutcomeClass.PROOF_B
        if result.error_kind == "TIMEOUT":
            return OutcomeClass.TIMEOUT
        if result.error_kind == "RATE_LIMITED":
            return OutcomeClass.WAF_OR_RATE_LIMITED
        if result.error_kind == "SYNTAX_ERR":
            return OutcomeClass.SYNTAX_OR_ENV_ERR
        if result.error_kind == "AUTH_REQUIRED":
            return OutcomeClass.AUTH_REQUIRED
        if result.error_kind == "TOOL_CRASH":
            return OutcomeClass.SYNTAX_OR_ENV_ERR
        if result.error_kind == "TOOL_UNAVAILABLE":
            return OutcomeClass.SYNTAX_OR_ENV_ERR
        if new_signals_count > 0:
            return OutcomeClass.SIGNAL_GAIN
        return OutcomeClass.NO_SIGNAL

    @staticmethod
    def compute_info_gain(
        outcome: OutcomeClass,
        new_signals_count: int,
        verified_findings: list[VerifiedFinding],
        duration_s: float,
    ) -> float:
        denom = max(0.5, float(duration_s))
        weighted = float(new_signals_count)
        for vf in verified_findings:
            weighted += 10.0 if vf.tier == FindingTier.TIER_A else 5.0
        if outcome in (
            OutcomeClass.NO_SIGNAL,
            OutcomeClass.TIMEOUT,
            OutcomeClass.SYNTAX_OR_ENV_ERR,
            OutcomeClass.WAF_OR_RATE_LIMITED,
            OutcomeClass.DUPLICATE_TRY,
            OutcomeClass.SCOPE_BLOCKED,
        ):
            return 0.0
        return round(weighted / denom, 4)

    @staticmethod
    def deterministic_lesson(
        outcome: OutcomeClass,
        result: StructuredToolResult,
        component: str,
        verified_findings: list[VerifiedFinding],
    ) -> str:
        if outcome == OutcomeClass.PROOF_A:
            titles = ", ".join(f.title for f in verified_findings[:2])
            return f"KEEP: {result.tool_name} proved Tier A impact on {component} in {result.duration_s:.1f}s ({titles})."
        if outcome == OutcomeClass.PROOF_B:
            titles = ", ".join(f.title for f in verified_findings[:2])
            return f"KEEP: {result.tool_name} verified Tier B exposure on {component} ({titles})."
        if outcome == OutcomeClass.SIGNAL_GAIN:
            sig = result.signals if isinstance(result.signals, dict) else {}
            if sig.get("strix_started"):
                return (
                    f"KEEP: detached {result.tool_name} scan started on {component} "
                    f"(run_id={sig['strix_started']}); poll with status/collect on later turns."
                )
            if sig.get("shannon_started"):
                return (
                    f"KEEP: detached {result.tool_name} scan started on {component} "
                    f"(run_id={sig['shannon_started']}); poll with status/collect on later turns."
                )
            return (
                f"KEEP: {result.tool_name} on {component} unlocked {len(result.discovered_assets)} asset(s), "
                f"{len(result.discovered_endpoints)} endpoint(s), {len(result.discovered_params)} param(s) in {result.duration_s:.1f}s."
            )
        if outcome == OutcomeClass.WAF_OR_RATE_LIMITED:
            sig = result.signals if isinstance(result.signals, dict) else {}
            if sig.get("waf_challenge"):
                return (
                    f"DISCARD: {result.tool_name} hit a WAF/bot-challenge (403 checkpoint) on {component}; "
                    f"pivot to stealth, browser/session capture, or alternate endpoints instead of repeating raw HTTP probes."
                )
            return f"DISCARD: {result.tool_name} triggered WAF/rate-limiting on {component}; use stealth/low-rate flags going forward."
        safe_args = redact_cli_args(result.args)
        if outcome == OutcomeClass.TIMEOUT:
            return f"DISCARD: {result.tool_name} with args {safe_args} timed out after {result.duration_s:.1f}s on {component}; scope templates/ports more tightly."
        if outcome == OutcomeClass.AUTH_REQUIRED:
            return f"DISCARD: {component} requires authentication for {result.tool_name}; obtain credentials or test auth-bypass paths first."
        if outcome == OutcomeClass.SYNTAX_OR_ENV_ERR:
            return f"DISCARD: {result.tool_name} failed (exit={result.exit_code}, {result.error_kind}) with args {safe_args}; avoid these flags."
        return f"DISCARD: {result.tool_name} yielded no new signal on {component} with args {safe_args}; pivot to another vector."

    async def distill_lesson(
        self,
        outcome: OutcomeClass,
        result: StructuredToolResult,
        component: str,
        verified_findings: list[VerifiedFinding],
    ) -> str:
        fallback = self.deterministic_lesson(outcome, result, component, verified_findings)
        # Economics: a cheap deterministic lesson already carries the concrete outcome for
        # NO_SIGNAL/SIGNAL_GAIN/AUTH_REQUIRED/SYNTAX/TIMEOUT/WAF. Spend LLM tokens only on
        # proofs (PROOF_A/PROOF_B), where the strategic lesson materially shapes chaining;
        # prior live logs spent 264 utility_compactor calls for 269 tries and 4.8M tokens.
        if self.router is None or outcome not in (OutcomeClass.PROOF_A, OutcomeClass.PROOF_B):
            return fallback
        try:
            resp = await self.router.chat(
                role="utility_compactor",
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "Distill a 1-2 sentence operational security assessment lesson from this try result. "
                            "Be concrete about what worked or failed so the planner avoids repeating dead ends."
                        ),
                    },
                    {
                        "role": "user",
                        "content": (
                            f"Component: {component}\nTool: {result.tool_name}\nArgs: {redact_cli_args(result.args)}\n"
                            f"Outcome: {outcome.value}\nDuration: {result.duration_s:.1f}s\nSummary: {redact_secrets_in_text(result.summary_text)}\n"
                            f"Verified findings: {[f.title for f in verified_findings]}"
                        ),
                    },
                ],
                temperature=0.1,
                max_tokens=180,
            )
            text = redact_secrets_in_text(resp.content.strip().replace("\n", " "))
            if 15 <= len(text) <= 320 and not self.router.is_refusal(text):
                return text
        except Exception:
            pass
        return fallback

    async def evaluate_and_commit(
        self,
        *,
        mission_id: str,
        step_num: int,
        hypothesis_id: int | None,
        component: str,
        command_hash: str,
        result: StructuredToolResult,
        verified_findings: list[VerifiedFinding],
    ) -> EvaluationReport:
        # Commit newly discovered assets to Attack Graph
        new_assets = 0
        for asset in result.discovered_assets:
            created = self.store.upsert_asset(
                mission_id,
                asset_type=str(asset.get("type", "host")),
                identifier=str(asset.get("identifier", result.target)),
                ip_v4=str(asset.get("ip_v4", "")),
                ip_v6=str(asset.get("ip_v6", "")),
                ports=list(asset.get("ports") or []),
                tech_stack=list(asset.get("tech_stack") or []),
            )
            if created:
                new_assets += 1

        # Persist discovered endpoints/params as attack-graph assets and count ONLY genuinely NEW
        # discoveries so re-running the same probe (e.g. http_probe returning the same 70 endpoints)
        # cannot inflate info_gain or get repeatedly marked KEEP.
        new_endpoints = 0
        for ep in result.discovered_endpoints[:200]:
            created_ep = self.store.upsert_asset(
                mission_id,
                asset_type="endpoint",
                identifier=str(ep),
                tech_stack=list(result.discovered_params[:10]),
            )
            if created_ep:
                new_endpoints += 1
        new_params = 0
        for pm in result.discovered_params[:100]:
            created_pm = self.store.upsert_asset(
                mission_id,
                asset_type="parameter",
                identifier=str(pm),
            )
            if created_pm:
                new_params += 1

        async_launch_signal = 0
        if isinstance(result.signals, dict) and (
            result.signals.get("strix_started") or result.signals.get("shannon_started")
        ):
            async_launch_signal = 1

        new_signals_count = (
            new_assets
            + new_endpoints
            + new_params
            + len(verified_findings)
            + async_launch_signal
        )

        outcome = self.classify_outcome(result, verified_findings, new_signals_count)
        info_gain = self.compute_info_gain(outcome, new_signals_count, verified_findings, result.duration_s)
        decision = (
            RatchetDecision.KEEP
            if outcome in (OutcomeClass.PROOF_A, OutcomeClass.PROOF_B, OutcomeClass.SIGNAL_GAIN)
            else RatchetDecision.DISCARD
        )
        lesson = await self.distill_lesson(outcome, result, component, verified_findings)

        try_id = self.store.record_try(
            mission_id=mission_id,
            step_num=step_num,
            hypothesis_id=hypothesis_id,
            component=component,
            tool_name=result.tool_name,
            command_hash=command_hash,
            args=result.args,
            duration_s=result.duration_s,
            exit_code=result.exit_code,
            outcome_class=outcome.value,
            info_gain_score=info_gain,
            ratchet_decision=decision.value,
            lesson_learned=lesson,
            artifact_path=result.artifact_path,
            summary={"summary_text": result.summary_text, "signals": result.signals},
        )

        # Persist lesson to mission memory
        self.store.add_lesson(
            mission_id,
            scope_key=component or result.tool_name,
            lesson_text=lesson,
            source_try_id=try_id,
            confidence=0.95 if outcome in (OutcomeClass.PROOF_A, OutcomeClass.PROOF_B) else 0.80,
        )

        # Persist verified findings
        for vf in verified_findings:
            vf.hypothesis_id = hypothesis_id
            vf.try_id = try_id
            self.store.add_finding(
                mission_id,
                hypothesis_id=hypothesis_id,
                try_id=try_id,
                tier=vf.tier.value,
                severity=vf.severity.value,
                title=vf.title,
                cve_cwe=vf.cve_cwe,
                affected_asset=vf.affected_asset,
                verifier_type=vf.verifier_type,
                proof_summary=vf.proof_summary,
                evidence_paths=vf.evidence_paths,
                root_cause=vf.root_cause,
                recommended_action=vf.recommended_action,
            )

        if self.event_logger:
            self.event_logger.info(
                EventCategory.ORCHESTRATOR,
                "TRY_EVALUATED",
                f"Try #{try_id} ({result.tool_name} on {component}): {outcome.value} -> {decision.value} (info_gain={info_gain})",
                mission_id=mission_id,
                component=component,
                details={
                    "try_id": try_id,
                    "tool": result.tool_name,
                    "outcome_class": outcome.value,
                    "ratchet_decision": decision.value,
                    "info_gain_score": info_gain,
                    "verified_findings": len(verified_findings),
                },
            )

        return EvaluationReport(
            try_id=try_id,
            outcome_class=outcome,
            info_gain_score=info_gain,
            ratchet_decision=decision,
            lesson_learned=lesson,
            new_signals_count=new_signals_count,
            verified_findings=verified_findings,
        )

    def promote_mission_priors(self, mission_id: str) -> int:
        """Promote anonymized technique priors into ~/.tools/playbook_memory.db at mission end."""
        if self.playbook_store is None:
            return 0
        assets = self.store.list_assets(mission_id)
        stack_label = "generic"
        for a in assets:
            if a.get("tech_stack_json") and a["tech_stack_json"] != "[]":
                stack_label = str(a["tech_stack_json"])[:60]
                break

        tries = self.store.list_tries(mission_id)
        promoted = 0
        for t in tries:
            self.playbook_store.record_prior(
                tech_stack=stack_label,
                layer=str(t.get("component", "general")),
                tool_name=str(t.get("tool_name", "")),
                profile_args_pattern=str(t.get("args_json", "[]")),
                succeeded=t.get("ratchet_decision") == "KEEP",
                blocked=t.get("outcome_class") in ("WAF_OR_RATE_LIMITED", "SCOPE_BLOCKED"),
                duration_s=float(t.get("duration_s", 0.0)),
                info_gain=float(t.get("info_gain_score", 0.0)),
                distilled_tip=str(t.get("lesson_learned", "")),
            )
            promoted += 1
        return promoted
