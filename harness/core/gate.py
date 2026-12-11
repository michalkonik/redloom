"""3-Mode Autonomy Slider & Approval Gate (interactive / semi-autonomous / autonomous)."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from harness.core.event_log import EventCategory, EventLogger
from harness.core.memory import MissionStore
from harness.models import ApprovalStatus, AutonomyMode, PlannedAction, RiskLevel


@dataclass
class GateResolution:
    decision: ApprovalStatus
    approval_id: int | None = None
    edited_args: list[str] | None = None
    operator_note: str = ""
    parked_non_blocking: bool = False


class ApprovalGate:
    """Enforces exact approval semantics for all 3 Autonomy Modes."""

    def __init__(
        self,
        store: MissionStore,
        mission_id: str,
        initial_mode: AutonomyMode = AutonomyMode.SEMI_AUTONOMOUS,
        *,
        on_approval_requested: Callable[[dict[str, Any]], Awaitable[None] | None] | None = None,
        event_logger: EventLogger | None = None,
    ) -> None:
        self.store = store
        self.mission_id = mission_id
        self.mode = initial_mode
        self._on_approval_requested = on_approval_requested
        self._event_logger = event_logger
        self._waiters: dict[int, asyncio.Future[GateResolution]] = {}
        self._waiter_risks: dict[int, RiskLevel] = {}

    def set_mode(self, new_mode: AutonomyMode) -> list[int]:
        """Switch autonomy mode live mid-session; auto-resolve pending approvals no longer required."""
        prev = self.mode
        self.mode = new_mode
        self.store.update_mission(self.mission_id, autonomy_mode=new_mode.value)
        auto_resolved: list[int] = []

        # Auto-approve any currently waiting approval cards that the new mode allows automatically
        for aid, fut in list(self._waiters.items()):
            if fut.done():
                continue
            risk = self._waiter_risks.get(aid, RiskLevel.INTRUSIVE)
            should_auto_approve = (
                new_mode == AutonomyMode.AUTONOMOUS
                or (new_mode == AutonomyMode.SEMI_AUTONOMOUS and risk != RiskLevel.INTRUSIVE)
            )
            if should_auto_approve:
                self.resolve(
                    aid,
                    ApprovalStatus.APPROVED,
                    operator_note=f"Auto-approved on live mode switch ({prev.value} -> {new_mode.value})",
                )
                auto_resolved.append(aid)

        # Also unpark any BLOCKED_APPROVAL hypotheses if switching to autonomous
        if new_mode == AutonomyMode.AUTONOMOUS:
            for app in self.store.list_approvals(self.mission_id, status="PENDING"):
                aid = int(app["id"])
                if aid not in auto_resolved:
                    self.resolve(
                        aid,
                        ApprovalStatus.APPROVED,
                        operator_note=f"Auto-approved parked action on switch to {new_mode.value}",
                    )
                    auto_resolved.append(aid)

        if self._event_logger and prev != new_mode:
            self._event_logger.info(
                EventCategory.GATE,
                "AUTONOMY_MODE_CHANGED",
                f"Autonomy mode changed: {prev.value} -> {new_mode.value} (auto-approved {len(auto_resolved)} pending approval(s))",
                mission_id=self.mission_id,
                component="gate",
                details={"from": prev.value, "to": new_mode.value, "auto_resolved_approvals": auto_resolved},
            )
        return auto_resolved

    def requires_approval(self, action: PlannedAction) -> bool:
        if self.mode == AutonomyMode.AUTONOMOUS:
            return False
        if self.mode == AutonomyMode.INTERACTIVE:
            return True
        # semi-autonomous: pause only on INTRUSIVE actions
        return action.risk_level == RiskLevel.INTRUSIVE

    async def check_or_request(
        self,
        action: PlannedAction,
        *,
        has_other_safe_hypotheses: bool = False,
        wait_timeout_s: float | None = None,
    ) -> GateResolution:
        """Evaluate whether `action` may run immediately, park, or await operator approval."""
        if not self.requires_approval(action):
            return GateResolution(decision=ApprovalStatus.APPROVED)

        summary = f"Run '{action.tool}' against '{action.target}' ({action.component}) with args {action.args}"
        approval_id = self.store.create_approval(
            self.mission_id,
            hypothesis_id=action.hypothesis_id,
            component=action.component,
            action_summary=summary,
            risk_level=action.risk_level.value,
        )
        card_payload = {
            "approval_id": approval_id,
            "mission_id": self.mission_id,
            "hypothesis_id": action.hypothesis_id,
            "component": action.component,
            "tool": action.tool,
            "target": action.target,
            "args": action.args,
            "risk_level": action.risk_level.value,
            "action_summary": summary,
            "status": ApprovalStatus.PENDING.value,
        }

        if self._event_logger:
            self._event_logger.info(
                EventCategory.GATE,
                "APPROVAL_REQUESTED",
                f"Approval #{approval_id} requested ({self.mode.value}, {action.risk_level.value}): {summary}",
                mission_id=self.mission_id,
                component="gate",
                details=card_payload,
            )

        if self._on_approval_requested is not None:
            res = self._on_approval_requested(card_payload)
            if asyncio.iscoroutine(res):
                await res

        # In semi-autonomous mode, if other safe hypotheses exist, park this one non-blocking!
        if self.mode == AutonomyMode.SEMI_AUTONOMOUS and has_other_safe_hypotheses:
            self.store.update_hypothesis(action.hypothesis_id, status="BLOCKED_APPROVAL")
            return GateResolution(
                decision=ApprovalStatus.PENDING,
                approval_id=approval_id,
                parked_non_blocking=True,
            )

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[GateResolution] = loop.create_future()
        self._waiters[approval_id] = fut
        self._waiter_risks[approval_id] = action.risk_level
        try:
            if wait_timeout_s is not None:
                return await asyncio.wait_for(fut, timeout=wait_timeout_s)
            return await fut
        finally:
            self._waiters.pop(approval_id, None)
            self._waiter_risks.pop(approval_id, None)

    def resolve(
        self,
        approval_id: int,
        decision: ApprovalStatus,
        *,
        edited_args: list[str] | None = None,
        operator_note: str = "",
    ) -> GateResolution:
        """Called by the localhost UI / API when operator clicks Approve / Edit / Skip."""
        self.store.resolve_approval(approval_id, decision.value, operator_note=operator_note)
        resolution = GateResolution(
            decision=decision,
            approval_id=approval_id,
            edited_args=edited_args,
            operator_note=operator_note,
        )

        # If this approval belonged to a parked hypothesis, unpark or discard it
        for app in self.store.list_approvals(self.mission_id):
            if int(app["id"]) == approval_id and app.get("hypothesis_id") is not None:
                hid = int(app["hypothesis_id"])
                if decision in (ApprovalStatus.APPROVED, ApprovalStatus.EDITED):
                    self.store.update_hypothesis(hid, status="PENDING")
                elif decision == ApprovalStatus.SKIPPED:
                    self.store.update_hypothesis(hid, status="DISCARDED")
                break

        if self._event_logger:
            self._event_logger.info(
                EventCategory.GATE,
                "APPROVAL_RESOLVED",
                f"Approval #{approval_id} resolved as {decision.value}",
                mission_id=self.mission_id,
                component="gate",
                details={"approval_id": approval_id, "decision": decision.value, "operator_note": operator_note},
            )

        fut = self._waiters.get(approval_id)
        if fut is not None and not fut.done():
            fut.set_result(resolution)
        return resolution
