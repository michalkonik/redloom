"""Outer Multi-Hour OODA Orchestrator State Machine."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Any, Awaitable, Callable

from harness.adapters.registry import AdapterRegistry
from harness.config import HarnessConfig
from harness.core.event_log import EventCategory, EventLogger
from harness.core.gate import ApprovalGate
from harness.core.learner import LearningRatchet
from harness.core.memory import ContextCompiler, MissionStore, PlaybookMemoryStore
from harness.core.planner import HypothesisPlanner, detect_command_type
from harness.core.resource_guard import MemorySnapshot, ResourceGuard
from harness.core.runner import ToolExecutorFn, ToolRunner
from harness.core.verifiers import DeterministicVerifier, EvidenceStore
from harness.llm.router import LlamaSwapRouter
from harness.models import (
    Allowlist,
    ApprovalStatus,
    AutonomyMode,
    MissionStatus,
    OutcomeClass,
    ResourceState,
)
from harness.policy.audit import AuditLogger
from harness.policy.scope_guard import ScopeGuard
from harness.reporting.exporter import ReportExporter


EventCallback = Callable[[str, dict[str, Any]], Awaitable[None] | None]


class MissionOrchestrator:
    """Drives the complete multi-hour OODA + Learning Ratchet campaign for one mission."""

    def __init__(
        self,
        *,
        mission_id: str,
        prompt: str,
        target: str,
        allowlist: Allowlist,
        config: HarnessConfig,
        mission_dir: Path,
        autonomy_mode: AutonomyMode = AutonomyMode.SEMI_AUTONOMOUS,
        max_hours: float | None = None,
        router: LlamaSwapRouter | None = None,
        playbook_store: PlaybookMemoryStore | None = None,
        event_logger: EventLogger | None = None,
        resource_guard: ResourceGuard | None = None,
        custom_executor: ToolExecutorFn | None = None,
        on_ui_event: EventCallback | None = None,
    ) -> None:
        self.mission_id = mission_id
        self.prompt = prompt
        self.target = target
        self.allowlist = allowlist
        self.config = config
        self.mission_dir = Path(mission_dir)
        self.mission_dir.mkdir(parents=True, exist_ok=True)
        self.max_hours = max_hours if max_hours is not None else config.mission.default_max_hours
        self.on_ui_event = on_ui_event
        self.event_logger = event_logger

        self.store = MissionStore(self.mission_dir)
        self.audit = AuditLogger(self.mission_dir / "audit.jsonl")
        self.scope_guard = ScopeGuard(allowlist, self.audit, event_logger=event_logger)
        self.evidence_store = EvidenceStore(self.mission_dir / "artifacts")
        self.adapters = AdapterRegistry(
            auto_discover=bool(getattr(config.offensive, "auto_discover_installed_tools", True)),
            tools_root=config.paths.resolve_tools_root(),
        )
        self.router = router
        self.playbook_store = playbook_store
        self.verifier = DeterministicVerifier()
        self.exporter = ReportExporter()

        self.context_compiler = ContextCompiler(
            program_md_path=config.paths.resolve_program_md(),
            context_window_tokens=config.llm.context_window_tokens,
            max_context_ratio=config.llm.max_context_ratio,
        )
        self.gate = ApprovalGate(
            self.store,
            mission_id,
            initial_mode=autonomy_mode,
            on_approval_requested=lambda card: self._emit_ui("approval_requested", card),
            event_logger=event_logger,
        )
        self.resource_guard = resource_guard or ResourceGuard(
            config.resource_guard,
            on_compact_session=self._handle_ram_compact,
            on_single_model_mode=self._handle_single_model_mode,
            on_emergency_pause=self._handle_emergency_ram_pause,
            on_alert=lambda level, payload: self._emit_ui("resource_alert", {"level": level, **payload}),
            event_logger=event_logger,
        )
        self.planner = HypothesisPlanner(
            self.store,
            self.adapters,
            playbook_store=playbook_store,
            router=router,
            offensive_mode=allowlist.offensive_mode,
        )
        self.learner = LearningRatchet(
            self.store,
            playbook_store=playbook_store,
            router=router,
            event_logger=event_logger,
        )
        self.runner = ToolRunner(
            config=config.runner,
            store=self.store,
            scope_guard=self.scope_guard,
            adapters=self.adapters,
            evidence_store=self.evidence_store,
            resource_guard=self.resource_guard,
            router=router,
            event_logger=event_logger,
            tools_root=config.paths.resolve_tools_root(),
            custom_executor=custom_executor,
            on_heartbeat=lambda hb: self._emit_ui("tool_heartbeat", hb),
        )

        # Runtime control state
        self.status = MissionStatus.INTAKE
        self.step_num = 0
        self.started_monotonic = 0.0
        self.synthesis_rounds = 0
        self.global_zero_signal_streak = 0
        self._pause_event = asyncio.Event()
        self._pause_event.set()  # set == running, clear == paused
        self._stop_requested = False
        self._steering_hints: list[str] = []
        self.last_report_paths: dict[str, Path] = {}
        self._activity_started_mono: float = time.monotonic()
        self.current_activity: dict[str, Any] = {
            "phase": "INTAKE",
            "detail": "Mission initialized and waiting to start.",
            "tool": "",
            "hypothesis_id": None,
            "model": "",
            "last_error": "",
            "updated_at": "",
        }

        # Initialize mission record if new, or resume from DB
        existing = self.store.get_mission(mission_id)
        if existing is None:
            cmd_type = detect_command_type(prompt)
            self.store.create_mission(
                mission_id=mission_id,
                prompt=prompt,
                target=target,
                command_type=cmd_type,
                autonomy_mode=autonomy_mode.value,
                max_hours=self.max_hours,
                config={"allowlist": allowlist.model_dump()},
            )
            (self.mission_dir / "allowlist.json").write_text(
                allowlist.model_dump_json(indent=2), encoding="utf-8"
            )
            self.store.add_chat_message(mission_id, "operator", prompt)
            self.planner.seed_initial_hypotheses(
                mission_id,
                command_type=cmd_type,
                target=target,
                max_attempts=config.mission.max_hypothesis_attempts,
            )
        else:
            ckpt = self.store.get_latest_checkpoint(mission_id)
            if ckpt:
                self.step_num = int(ckpt["step_num"])
                self.context_compiler.rolling_brief = str(ckpt["rolling_summary"])

    async def _emit_ui(self, event_type: str, payload: dict[str, Any]) -> None:
        if self.on_ui_event is None:
            return
        res = self.on_ui_event(event_type, {"mission_id": self.mission_id, **payload})
        if asyncio.iscoroutine(res):
            await res

    def _handle_ram_compact(self, target_ratio: float) -> None:
        self.context_compiler.compact(self.store, self.mission_id, self.step_num, target_ratio=target_ratio)

    def _handle_single_model_mode(self, enabled: bool) -> None:
        if self.router is not None:
            self.router.set_single_model_mode(enabled)

    async def _handle_emergency_ram_pause(self, snapshot: MemorySnapshot, killed_child: str) -> None:
        self.context_compiler.compact(self.store, self.mission_id, self.step_num, target_ratio=0.20)
        self.status = MissionStatus.PAUSED_LOW_RAM
        self.store.update_mission(self.mission_id, status=self.status.value)
        self._pause_event.clear()
        msg = f"Mission paused cleanly (PAUSED_LOW_RAM) at {snapshot.available_gb:.1f} GB available RAM (terminated child: {killed_child})."
        self.store.add_chat_message(self.mission_id, "system", msg)
        if self.event_logger:
            self.event_logger.critical(
                EventCategory.ORCHESTRATOR,
                "MISSION_PAUSED_LOW_RAM",
                msg,
                mission_id=self.mission_id,
                component="orchestrator",
            )
        await self._emit_ui("status_change", {"status": self.status.value, "message": msg})

    async def _set_activity(
        self,
        phase: str,
        detail: str,
        *,
        tool: str = "",
        hypothesis_id: int | None = None,
        model: str = "",
        last_error: str | None = None,
    ) -> None:
        self._activity_started_mono = time.monotonic()
        self.current_activity = {
            "phase": phase,
            "detail": detail,
            "tool": tool,
            "hypothesis_id": hypothesis_id,
            "model": model,
            "last_error": last_error if last_error is not None else self.current_activity.get("last_error", ""),
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        await self._emit_ui("activity_update", self.get_activity_snapshot())

    def get_activity_snapshot(self) -> dict[str, Any]:
        mission_elapsed = (
            round(max(0.0, time.monotonic() - self.started_monotonic), 1)
            if self.started_monotonic > 0
            else 0.0
        )
        return {
            **self.current_activity,
            "status": self.status.value,
            "step_num": self.step_num,
            "phase_elapsed_s": round(max(0.0, time.monotonic() - self._activity_started_mono), 1),
            "mission_elapsed_s": mission_elapsed,
        }

    # --- Live Operator Controls ---
    def steer(self, operator_message: str) -> None:
        self._steering_hints.append(operator_message)
        self.store.add_chat_message(self.mission_id, "operator", operator_message)

    def pause(self) -> None:
        self._pause_event.clear()
        self.status = MissionStatus.PAUSED
        self.store.update_mission(self.mission_id, status=self.status.value)
        self.context_compiler.compact(self.store, self.mission_id, self.step_num)
        self._activity_started_mono = time.monotonic()
        self.current_activity.update(
            {
                "phase": "PAUSED",
                "detail": "Mission paused by operator. Click Resume to continue from checkpoint.",
                "tool": "",
            }
        )

    def resume(self) -> None:
        ckpt = self.store.get_latest_checkpoint(self.mission_id)
        if ckpt:
            self.step_num = max(self.step_num, int(ckpt["step_num"]))
            self.context_compiler.rolling_brief = str(ckpt["rolling_summary"])
        self.status = MissionStatus.RUNNING
        self.store.update_mission(self.mission_id, status=self.status.value)
        self._activity_started_mono = time.monotonic()
        self.current_activity.update(
            {
                "phase": "RUNNING",
                "detail": "Resuming mission from latest checkpoint...",
            }
        )
        self._pause_event.set()

    def stop(self) -> None:
        self._stop_requested = True
        self._activity_started_mono = time.monotonic()
        self.current_activity.update(
            {
                "phase": "STOPPING",
                "detail": "Stopping mission and finalizing report...",
            }
        )
        self._pause_event.set()

    @staticmethod
    def _top_ram_processes_summary(limit: int = 3) -> str:
        try:
            import psutil

            procs: list[tuple[float, str]] = []
            for p in psutil.process_iter(["name", "memory_info"]):
                try:
                    mi = p.info.get("memory_info")
                    if mi and mi.rss > 0:
                        procs.append((mi.rss / (1024.0 ** 3), str(p.info.get("name") or "?")))
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            procs.sort(key=lambda x: x[0], reverse=True)
            if procs:
                return ", ".join(f"{name} ({gb:.1f} GB)" for gb, name in procs[:limit])
        except Exception:
            pass
        return "external host workload"

    def set_autonomy_mode(self, mode: AutonomyMode) -> list[int]:
        return self.gate.set_mode(mode)

    def _consecutive_zero_signal_on_hypothesis(self, hypothesis_id: int) -> int:
        tries = self.store.list_tries(self.mission_id, hypothesis_id=hypothesis_id)
        streak = 0
        for t in reversed(tries):
            if t["ratchet_decision"] == "DISCARD":
                streak += 1
            else:
                break
        return streak

    async def run(self, *, max_steps: int | None = None) -> dict[str, Any]:
        """Run the outer OODA campaign loop until completion, budget exhaustion, or stop."""
        self.started_monotonic = time.monotonic()
        self.status = MissionStatus.RUNNING
        self.store.update_mission(self.mission_id, status=self.status.value)
        if self.event_logger:
            self.event_logger.info(
                EventCategory.ORCHESTRATOR,
                "MISSION_STARTED",
                f"Mission '{self.mission_id}' started on '{self.target}' in {self.gate.mode.value} mode",
                mission_id=self.mission_id,
                component="orchestrator",
            )
        await self._emit_ui("status_change", {"status": self.status.value, "mode": self.gate.mode.value})
        await self._set_activity("SELECTING_HYPOTHESIS", f"Starting campaign on {self.target} ({self.gate.mode.value} mode)...")

        steps_executed = 0
        max_seconds = self.max_hours * 3600.0

        try:
            return await self._run_loop(max_steps=max_steps, max_seconds=max_seconds)
        except asyncio.CancelledError:
            self.status = MissionStatus.STOPPED
            self.store.update_mission(self.mission_id, status=self.status.value)
            await self._set_activity("STOPPED", "Mission task cancelled.")
            raise
        except Exception as exc:
            self.status = MissionStatus.FAILED
            self.store.update_mission(self.mission_id, status=self.status.value)
            err_msg = f"Mission failed with unhandled error: {exc}"
            self.store.add_chat_message(self.mission_id, "system", err_msg)
            if self.event_logger:
                self.event_logger.critical(
                    EventCategory.ORCHESTRATOR,
                    "MISSION_ERROR",
                    err_msg,
                    mission_id=self.mission_id,
                    component="orchestrator",
                    details={"error": str(exc)},
                )
            await self._set_activity("FAILED", err_msg, last_error=str(exc))
            await self._emit_ui("mission_error", {"status": "FAILED", "error": str(exc)})
            return {"mission_id": self.mission_id, "status": "FAILED", "error": str(exc)}

    async def _run_loop(self, *, max_steps: int | None, max_seconds: float) -> dict[str, Any]:
        steps_executed = 0
        waiting_for_ram = False

        while not self._stop_requested:
            # Wait if paused (operator pause or PAUSED_LOW_RAM)
            await self._pause_event.wait()
            if self._stop_requested:
                break

            if (time.monotonic() - self.started_monotonic) >= max_seconds:
                self.store.add_chat_message(self.mission_id, "agent", "Wall-clock time budget reached; moving to reporting.")
                break
            if max_steps is not None and steps_executed >= max_steps:
                break

            # Pre-step ResourceGuard check
            snap = await self.resource_guard.check_and_enforce()
            if snap.state == ResourceState.RED:
                threshold_gb = self.config.resource_guard.orange_min_available_gb
                threshold_pct = self.config.resource_guard.red_used_pct
                top_procs = self._top_ram_processes_summary()
                reason = (
                    f"Paused (WAITING_RAM): Host available RAM is {snap.available_gb:.2f} / {snap.total_gb:.1f} GB "
                    f"({snap.used_pct:.1f}% used), below safety floor ({threshold_gb:.2f} GB free / {threshold_pct:.1f}% max). "
                    f"Top memory holders: {top_procs}. "
                    f"Will auto-resume automatically once RAM recovers (or switch to a lighter model in the Models tab)."
                )
                await self._set_activity("WAITING_RAM", reason)
                if not waiting_for_ram:
                    waiting_for_ram = True
                    self.store.add_chat_message(self.mission_id, "system", reason)
                    await self._emit_ui("chat", {"role": "system", "content": reason})
                await asyncio.sleep(5.0)
                continue

            if waiting_for_ram:
                waiting_for_ram = False
                resume_msg = (
                    f"Host RAM recovered ({snap.available_gb:.2f} / {snap.total_gb:.1f} GB free, {snap.state.value}). "
                    f"Resuming mission automatically."
                )
                self.store.add_chat_message(self.mission_id, "system", resume_msg)
                await self._emit_ui("chat", {"role": "system", "content": resume_msg})

            # 2. SELECT HYPOTHESIS
            hyp = self.planner.select_next_hypothesis(self.mission_id, skip_blocked=True)
            if hyp is None:
                # If blocked approvals exist and no safe work remains, check if any remain
                blocked = [h for h in self.store.list_hypotheses(self.mission_id) if h["status"] == "BLOCKED_APPROVAL"]
                if blocked:
                    hyp = blocked[0]
                    self.store.update_hypothesis(int(hyp["id"]), status="PENDING")
                elif self.synthesis_rounds < self.config.mission.max_synthesis_rounds:
                    self.synthesis_rounds += 1
                    new_ids = self.planner.synthesize_followup_hypotheses(self.mission_id, self.synthesis_rounds)
                    if new_ids:
                        continue
                    break
                else:
                    break

            hid = int(hyp["id"])
            self.store.update_hypothesis(hid, status="ACTIVE")

            # 1. COMPILE CONTEXT (RAM)
            ratio_cap = (
                self.config.llm.yellow_context_ratio
                if snap.state in (ResourceState.YELLOW, ResourceState.ORANGE)
                else self.config.llm.max_context_ratio
            )
            compiled_ctx, ctx_tokens, ctx_ratio = self.context_compiler.compile(
                self.store,
                self.mission_id,
                active_hypothesis=hyp,
                ratio_override=ratio_cap,
            )

            # 3. PLAN NEXT TRY
            plan_model = self.router.get_model_for_role("orchestrator") if self.router else "deterministic"
            await self._set_activity(
                "PLANNING_LLM",
                f"Planning next try for Hypothesis #{hid} ({hyp['component']}) using {plan_model}...",
                hypothesis_id=hid,
                model=plan_model,
            )
            action = await self.planner.plan_next_action(
                mission_id=self.mission_id,
                hypothesis=hyp,
                target=self.target,
                compiled_context=compiled_ctx,
                steering_hints=self._steering_hints,
            )

            # 4. CHECK MODE & APPROVAL GATE
            other_safe = any(
                h["id"] != hid and h["status"] in ("PENDING", "ACTIVE")
                for h in self.store.list_hypotheses(self.mission_id)
            )
            if self.gate.requires_approval(action):
                await self._set_activity(
                    "AWAITING_APPROVAL",
                    f"Waiting for operator approval to run '{action.tool}' on {action.target} ({action.risk_level.value})",
                    tool=action.tool,
                    hypothesis_id=hid,
                )
            gate_res = await self.gate.check_or_request(action, has_other_safe_hypotheses=other_safe)
            if gate_res.parked_non_blocking:
                await self._emit_ui("chat", {"role": "agent", "content": f"Parked intrusive hypothesis #{hid} awaiting approval; continuing safe hypotheses."})
                continue
            if gate_res.decision == ApprovalStatus.SKIPPED:
                self.store.update_hypothesis(hid, status="DISCARDED")
                self.store.add_chat_message(self.mission_id, "agent", f"Skipped hypothesis #{hid} per operator decision.")
                continue
            if gate_res.decision == ApprovalStatus.EDITED and gate_res.edited_args is not None:
                action.args = gate_res.edited_args

            # 5. EXECUTE (Inner Recovery Loop)
            self.step_num += 1
            steps_executed += 1
            await self._set_activity(
                "EXECUTING_TOOL",
                f"Running {action.tool} {' '.join(action.args)} against {action.target}...",
                tool=action.tool,
                hypothesis_id=hid,
            )
            result, cmd_hash, special = await self.runner.execute(self.mission_id, self.step_num, action)

            if special == "SCOPE_BLOCKED":
                self.store.record_try(
                    mission_id=self.mission_id,
                    step_num=self.step_num,
                    hypothesis_id=hid,
                    component=action.component,
                    tool_name=action.tool,
                    command_hash=cmd_hash,
                    args=action.args,
                    duration_s=0.0,
                    exit_code=126,
                    outcome_class=OutcomeClass.SCOPE_BLOCKED.value,
                    info_gain_score=0.0,
                    ratchet_decision="DISCARD",
                    lesson_learned=f"SCOPE_BLOCKED: {result.summary_text}",
                    artifact_path="",
                    summary={"error": result.summary_text},
                )
                self.store.add_lesson(
                    self.mission_id,
                    scope_key=action.component,
                    lesson_text=f"Never target outside allowlist: {result.summary_text}",
                )
                self.store.update_hypothesis(hid, status="DISCARDED")
                continue

            if special == "DUPLICATE_TRY":
                attempts = int(hyp["attempts"]) + 1
                self.store.update_hypothesis(hid, attempts=attempts, status="EXHAUSTED" if attempts >= int(hyp["max_attempts"]) else "PENDING")
                continue

            if special == "DEFERRED_RAM":
                self.store.update_hypothesis(hid, status="PENDING")
                await asyncio.sleep(0.05)
                continue

            # 6. DETERMINISTIC VERIFY + EVALUATE, LOG & LEARN (The Ratchet)
            await self._set_activity(
                "EVALUATING",
                f"Evaluating {action.tool} output ({result.duration_s:.1f}s) and distilling lesson...",
                tool=action.tool,
                hypothesis_id=hid,
            )
            verified = self.verifier.verify_result(result, hypothesis_id=hid)
            eval_rep = await self.learner.evaluate_and_commit(
                mission_id=self.mission_id,
                step_num=self.step_num,
                hypothesis_id=hid,
                component=action.component,
                command_hash=cmd_hash,
                result=result,
                verified_findings=verified,
            )

            attempts = int(hyp["attempts"]) + 1
            if eval_rep.outcome_class in (OutcomeClass.PROOF_A, OutcomeClass.PROOF_B):
                self.store.update_hypothesis(hid, attempts=attempts, status="PROVEN")
                self.global_zero_signal_streak = 0
                for vf in verified:
                    msg = f"Verified {vf.tier.value} [{vf.severity.value}] {vf.title} on {vf.affected_asset} ({vf.verifier_type})"
                    self.store.add_chat_message(self.mission_id, "agent", msg, {"finding": vf.model_dump()})
                    await self._emit_ui("finding_verified", vf.model_dump())
            else:
                zero_streak = self._consecutive_zero_signal_on_hypothesis(hid)
                if eval_rep.ratchet_decision.value == "KEEP":
                    self.global_zero_signal_streak = 0
                else:
                    self.global_zero_signal_streak += 1

                if zero_streak >= 3 or attempts >= int(hyp["max_attempts"]):
                    self.store.update_hypothesis(hid, attempts=attempts, status="EXHAUSTED")
                else:
                    self.store.update_hypothesis(hid, attempts=attempts, status="PENDING")

            await self._emit_ui(
                "try_recorded",
                {
                    "try_id": eval_rep.try_id,
                    "step_num": self.step_num,
                    "hypothesis_id": hid,
                    "component": action.component,
                    "tool": action.tool,
                    "args": result.args,
                    "duration_s": round(result.duration_s, 2),
                    "exit_code": result.exit_code,
                    "error_kind": result.error_kind,
                    "summary_text": result.summary_text,
                    "artifact_filename": Path(result.artifact_path).name if result.artifact_path else "",
                    "outcome_class": eval_rep.outcome_class.value,
                    "info_gain_score": eval_rep.info_gain_score,
                    "ratchet_decision": eval_rep.ratchet_decision.value,
                    "lesson_learned": eval_rep.lesson_learned,
                    "context_tokens": ctx_tokens,
                    "context_ratio": ctx_ratio,
                },
            )

            # 7. COMPACT, RESOURCE CHECK & CHECKPOINT
            if (
                self.step_num % self.config.mission.compaction_interval_tries == 0
                or ctx_ratio >= self.config.llm.max_context_ratio
                or snap.state != ResourceState.GREEN
            ):
                self.context_compiler.compact(self.store, self.mission_id, self.step_num)
                if self.event_logger:
                    self.event_logger.info(
                        EventCategory.CHECKPOINT,
                        "MISSION_COMPACTED",
                        f"Compacted working brief and saved checkpoint at step {self.step_num}",
                        mission_id=self.mission_id,
                        component="memory",
                    )

            # 8. WATCHDOG
            if self.config.mission.stop_on_objective_proof and any(
                f.tier.value == "TIER_A" for f in verified
            ):
                break
            if self.global_zero_signal_streak >= self.config.mission.global_stagnation_tries:
                self.store.add_chat_message(
                    self.mission_id,
                    "agent",
                    "Global stagnation threshold reached; moving to reporting.",
                )
                break

        # REPORTING & CROSS-MISSION PLAYBOOK PROMOTION
        self.status = MissionStatus.REPORTING
        self.store.update_mission(self.mission_id, status=self.status.value)
        await self._set_activity("REPORTING", "Promoting anonymized priors and exporting Markdown/SARIF/JSON reports...")
        self.learner.promote_mission_priors(self.mission_id)

        mission_row = self.store.get_mission(self.mission_id) or {}
        findings_rows = self.store.list_findings(self.mission_id)
        tries_rows = self.store.list_tries(self.mission_id)
        lessons_rows = self.store.list_lessons(self.mission_id, limit=50)
        assets_rows = self.store.list_assets(self.mission_id)

        self.last_report_paths = self.exporter.export_all(
            out_dir=self.mission_dir / "reports",
            mission=mission_row,
            findings=findings_rows,
            tries=tries_rows,
            lessons=lessons_rows,
            assets=assets_rows,
        )

        self.status = MissionStatus.STOPPED if self._stop_requested else MissionStatus.COMPLETE
        self.store.update_mission(self.mission_id, status=self.status.value)
        summary_msg = (
            f"Assessment {self.status.value}: {len(findings_rows)} verified finding(s) "
            f"across {len(tries_rows)} tries. Report exported to {self.last_report_paths['markdown']}."
        )
        await self._set_activity(self.status.value, summary_msg)
        self.store.add_chat_message(self.mission_id, "agent", summary_msg)
        if self.event_logger:
            self.event_logger.info(
                EventCategory.ORCHESTRATOR,
                "MISSION_COMPLETE",
                summary_msg,
                mission_id=self.mission_id,
                component="orchestrator",
                details={"findings": len(findings_rows), "tries": len(tries_rows)},
            )
        await self._emit_ui(
            "mission_complete",
            {
                "status": self.status.value,
                "findings_count": len(findings_rows),
                "tries_count": len(tries_rows),
                "report_paths": {k: str(v) for k, v in self.last_report_paths.items()},
            },
        )
        return {
            "mission_id": self.mission_id,
            "status": self.status.value,
            "findings": findings_rows,
            "tries": tries_rows,
            "lessons": lessons_rows,
            "report_paths": {k: str(v) for k, v in self.last_report_paths.items()},
        }
