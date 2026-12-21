"""Outer Multi-Hour OODA Orchestrator State Machine."""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Awaitable, Callable

from harness.adapters.registry import AdapterRegistry
from harness.config import HarnessConfig
from harness.core.autoresearch import ResultsLedger, TargetProfile, derive_negative_constraint
from harness.core.bounty_docs import BountyProgramLibrary
from harness.core.bounty_planner import (
    AssessmentPlan,
    BountyBriefContext,
    BountyPlanRefiner,
    PlanIterationRecord,
    build_bounty_context,
)
from harness.core.bounty_reports import BountyReportLibrary
from harness.core.coverage import CoverageMatrix, classify_target_kind
from harness.core.event_log import EventCategory, EventLogger
from harness.core.gate import ApprovalGate
from harness.core.learner import LearningRatchet
from harness.core.markdown_brain import MarkdownBrain, format_tool_catalog_for_prompt
from harness.core.memory import ContextCompiler, MissionStore, PlaybookMemoryStore
from harness.core.planner import HypothesisPlanner, detect_command_type
from harness.core.profile_library import ProfileLibrary
from harness.core.profiler import TargetProfiler
from harness.core.redaction import redact_cli_args, redact_secrets_in_text
from harness.core.reflector import MissionReflector
from harness.core.resource_guard import MemorySnapshot, ResourceGuard
from harness.core.runner import ToolExecutorFn, ToolRunner
from harness.core.verifiers import DeterministicVerifier, EvidenceStore
from harness.llm.router import LlamaSwapRouter, set_mission_context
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


def _pid_running(pid: int) -> bool:
    """True when a process with this pid exists on this host (OAST client liveness signal).

    Mirrors the check the OAST tool itself uses to report `listener_live`, so the orchestrator's
    runtime facts and the tool's own signal cannot disagree about the same listener.
    """
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # it exists, it is just not ours to signal
    except OSError:
        return False
    return True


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
        max_iterations: int | None = None,
        router: LlamaSwapRouter | None = None,
        playbook_store: PlaybookMemoryStore | None = None,
        event_logger: EventLogger | None = None,
        resource_guard: ResourceGuard | None = None,
        custom_executor: ToolExecutorFn | None = None,
        on_ui_event: EventCallback | None = None,
        profile_library: ProfileLibrary | None = None,
        bounty_library: BountyProgramLibrary | None = None,
        bounty_report_library: BountyReportLibrary | None = None,
        operator_attachments: list[dict[str, Any]] | None = None,
        additional_context: str = "",
        bounty_id: str = "",
        http_required_headers: dict[str, str] | None = None,
        http_program_key: str | None = None,
    ) -> None:
        self.mission_id = mission_id
        self.prompt = prompt
        self.target = target
        self.allowlist = allowlist
        self.config = config
        self.mission_dir = Path(mission_dir)
        self.mission_dir.mkdir(parents=True, exist_ok=True)
        raw_hours = max_hours if max_hours is not None else config.mission.default_max_hours
        self.max_hours: float | None = float(raw_hours) if (raw_hours is not None and float(raw_hours) > 0) else None
        raw_iters = max_iterations if max_iterations is not None else config.mission.max_iterations
        self.max_iterations: int | None = int(raw_iters) if (raw_iters is not None and int(raw_iters) > 0) else None
        self.explicit_max_steps: int | None = None
        self.on_ui_event = on_ui_event
        self.event_logger = event_logger
        self.profile_library = profile_library
        self.bounty_library = bounty_library
        self.bounty_report_library = bounty_report_library
        self.operator_attachments: list[dict[str, Any]] = list(operator_attachments or [])
        self.additional_context: str = (additional_context or "").strip()
        self.bounty_id: str = (bounty_id or "").strip().upper()
        self.profile_id: str = ""
        self.bounty_context: BountyBriefContext | None = None
        self.assessment_plan: AssessmentPlan | None = None
        self.bounty_reports_created: list[dict[str, Any]] = []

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
        self.brain = MarkdownBrain(program_md_path=config.paths.resolve_program_md())
        self.planner = HypothesisPlanner(
            self.store,
            self.adapters,
            playbook_store=playbook_store,
            router=router,
            offensive_mode=allowlist.offensive_mode,
            breadth_first_tries=config.mission.min_tries_per_area,
            check_tool_availability=custom_executor is None,
            brain=self.brain,
        )
        self.learner = LearningRatchet(
            self.store,
            playbook_store=playbook_store,
            router=router,
            event_logger=event_logger,
        )
        self.reflector = MissionReflector(
            self.store,
            router=router,
        )
        # Per-mission compliance/egress override: a mission attached to a bounty program must
        # carry THAT program's mandated HTTP headers (e.g. BP-0003 requires User-Agent
        # 'decathlon-bug-bounty') and an egress namespace keyed to the program, without the
        # operator editing the global config or restarting the server per program. Falls back to
        # the global runner config when nothing is supplied, so standalone runs are unchanged.
        runner_cfg = config.runner
        _rc_update: dict[str, Any] = {}
        if http_required_headers is not None:
            _rc_update["http_required_headers"] = dict(http_required_headers)
        _pgk = (http_program_key or "").strip() or (self.bounty_id or "")
        if _pgk and _pgk != config.runner.http_program_key:
            _rc_update["http_program_key"] = _pgk
        if _rc_update:
            runner_cfg = config.runner.model_copy(update=_rc_update)
        self.runner = ToolRunner(
            config=runner_cfg,
            store=self.store,
            scope_guard=self.scope_guard,
            adapters=self.adapters,
            evidence_store=self.evidence_store,
            resource_guard=self.resource_guard,
            router=router,
            event_logger=event_logger,
            tools_root=config.paths.resolve_tools_root(),
            custom_executor=custom_executor,
            replay_below_floor=lambda: self.current_wave > 1 and (self.max_iterations is None or self.iterations_counted < self.max_iterations),
            on_heartbeat=lambda hb: self._emit_ui("tool_heartbeat", hb),
        )

        # Runtime control state
        self.status = MissionStatus.INTAKE
        self.step_num = 0
        self.started_monotonic = 0.0
        self.synthesis_rounds = 0
        self.global_zero_signal_streak = 0
        self.iterations_counted = 0  # counted campaign iterations (excl. DUPLICATE_TRY/DEFERRED_RAM)
        self._stagnation_escalations = 0  # livelock guard: global-stagnation escalations performed this mission
        self.coverage = CoverageMatrix(self.store)
        # Karpathy autoresearch loop state: results.tsv ledger + live target profile + waves.
        self.ledger = ResultsLedger(self.mission_dir / "results.tsv")
        self.target_profile = TargetProfile.load_existing(self.target, self.mission_dir)
        self.current_wave = 1
        self._layer_discard_streak: dict[str, int] = {}
        self._layer_dup_streak: dict[str, int] = {}
        self._pause_event = asyncio.Event()
        self._pause_event.set()  # set == running, clear == paused
        self._stop_requested = False
        self._stop_reason = ""
        self._detached_strix_started = False
        # Cost gate for LLM chaining: synthesize once per genuinely new lead batch, spaced by
        # >=12 steps and capped per mission. Prior logs ran 121 chaining LLM calls for 269 tries.
        self._chained_leads_seen: set[str] = set()
        self._last_chained_step = -100
        self._chaining_calls = 0
        self._steering_hints: list[str] = []
        if self.additional_context:
            self._steering_hints.append(f"Operator additional context: {self.additional_context[:1500]}")
        if self.operator_attachments:
            att_dir = self.mission_dir / "operator_attachments"
            att_dir.mkdir(parents=True, exist_ok=True)
            for att in self.operator_attachments:
                fname = Path(str(att.get("filename") or "instructions.txt")).name
                content = str(att.get("content") or "")
                if content:
                    (att_dir / fname).write_text(content, encoding="utf-8")
                    self._steering_hints.append(f"Attached instruction file '{fname}':\n{content[:2000]}")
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
                max_hours=self.max_hours or 0.0,
                config={
                    "allowlist": allowlist.model_dump(),
                    "bounty_id": self.bounty_id,
                    "limits": {
                        "max_hours": self.max_hours,
                        "max_iterations": self.max_iterations,
                    },
                },
            )
            (self.mission_dir / "allowlist.json").write_text(
                allowlist.model_dump_json(indent=2), encoding="utf-8"
            )
            self.store.add_chat_message(mission_id, "operator", prompt)
            if not config.mission.profiling_enabled:
                # Without Phase 0 profiling there is no coverage seeding; fall back to
                # the command-type template hypotheses (legacy behavior).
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

        mission_row = self.store.get_mission(mission_id) or {}
        self.command_type = str(mission_row.get("command_type") or detect_command_type(prompt))
        self.target_kind = classify_target_kind(target, self.command_type)
        self._intake_bounty_knowledge()
        if self.bounty_id and self.bounty_id != bounty_id:
            stored_config = json.loads(mission_row.get("config_json") or "{}")
            if stored_config.get("bounty_id") != self.bounty_id:
                self.store.update_mission(mission_id, config={**stored_config, "bounty_id": self.bounty_id})

    def _intake_bounty_knowledge(self) -> BountyBriefContext:
        """Phase 0a: Consolidate bounty brief, attached .md files, and vault rules before probing."""
        bounty_meta: dict[str, Any] | None = None
        if self.bounty_library is not None:
            if self.bounty_id:
                bounty_meta = self.bounty_library.get_bounty(self.bounty_id)
            if bounty_meta is None:
                bounty_meta = self.bounty_library.find_bounty_for_target(self.target)
                if bounty_meta is not None and not self.bounty_id:
                    self.bounty_id = str(bounty_meta.get("bounty_id") or "").upper()

        ctx = build_bounty_context(
            bounty_meta=bounty_meta,
            operator_attachments=self.operator_attachments,
            additional_context=self.additional_context,
        )
        if ctx.bounty_id and not self.bounty_id:
            self.bounty_id = ctx.bounty_id
        self.bounty_context = ctx

        # Inject operator-provided test account credentials from the bounty program brief
        # into ToolRunner's subprocess environment (never logged to CLI args or artifacts).
        self._sync_bounty_auth_env(ctx)

        # Enforce out-of-scope exclusions in ScopeGuard BEFORE any Phase-0 probe runs
        if ctx.out_of_scope_targets:
            from urllib.parse import urlparse

            for raw_oos in ctx.out_of_scope_targets:
                host = (urlparse(raw_oos).hostname or raw_oos).strip().lower().split("/")[0]
                if host and host not in self.allowlist.excluded_hosts:
                    self.allowlist.excluded_hosts.append(host)

        # Record bounty program Must-Not-Do guardrails as hard negative constraints
        for rule in ctx.must_not_do[:10]:
            self.store.add_constraint(
                self.mission_id,
                scope_key="*",
                constraint_type="BOUNTY_PROHIBITED",
                pattern=rule[:80],
                remediation=f"Bounty policy guardrail: {rule[:200]}",
            )
        return ctx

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

    def _runtime_facts(self) -> dict[str, Any]:
        """Precondition facts provable from local mission state, for tool choice and fast-skip.

        Only measured facts are published. An absent key means UNKNOWN, which leaves the tool's
        contract advisory; a guessed False would silently cost a finding, so none is inferred.
        The runner may only skip on facts listed in its own SKIP_FACT_RULES.
        """
        facts: dict[str, Any] = {}
        try:
            sessions = self.store.list_oast_sessions(self.mission_id)
        except Exception:  # noqa: BLE001 - advisory signal; never fail a mission over it
            return facts
        if sessions:
            # Only a session row for THIS mission counts, and only if its recorded host and
            # client process are both there -- a stopped listener is reported as False, which is
            # the difference between 'poll found nothing' and 'poll could not have found anything'.
            facts["oast_listener_live"] = any(
                str(row.get("status")) == "active"
                and str(row.get("domain") or "")
                and _pid_running(int(row.get("client_pid") or 0))
                for row in sessions
            )
        registry = self.store.mission_dir / "artifacts" / "oast" / "canaries.json"
        if registry.exists():
            try:
                payload = json.loads(registry.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                payload = None
            records = payload.get("canaries") if isinstance(payload, dict) else None
            if isinstance(records, list):  # unreadable registry = unknown, never 'nothing registered'
                facts["oast_canaries_registered"] = bool(records)
        return facts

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

    def _sync_bounty_auth_env(self, ctx: BountyBriefContext | None) -> None:
        """Pass operator-provided bounty test accounts into ToolRunner env vars (BH_AUTH_*)."""
        accounts = (getattr(ctx, "test_accounts", None) or getattr(ctx, "accounts", None)) if ctx is not None else None
        if not accounts:
            return
        env_map: dict[str, str] = {}
        suffixes = ("A", "B")
        for idx, acc in enumerate(accounts[:2]):
            if not isinstance(acc, dict):
                continue
            suf = suffixes[idx]
            user = str(acc.get("email") or acc.get("username") or "").strip()
            pw = str(acc.get("password") or "").strip()
            tok = str(acc.get("token") or "").strip()
            rtok = str(acc.get("refresh_token") or acc.get("refreshToken") or "").strip()
            if user:
                env_map[f"BH_AUTH_USER_{suf}"] = user
            if pw:
                env_map[f"BH_AUTH_PASS_{suf}"] = pw
            if tok:
                env_map[f"BH_AUTH_TOKEN_{suf}"] = tok
            if rtok:
                env_map[f"BH_AUTH_REFRESH_TOKEN_{suf}"] = rtok
            # Program-wide auth hints (same for both identities): a non-default login endpoint
            # or a Firebase Identity Toolkit web API key. tier2_auth also mines JS for the
            # key as a fallback, but an operator-supplied value is authoritative.
            lu = str(acc.get("login_url") or "").strip()
            fb = str(acc.get("firebase_key") or "").strip()
            if lu:
                env_map.setdefault("BH_AUTH_LOGIN_URL", lu)
            if fb:
                env_map.setdefault("BH_AUTH_FIREBASE_KEY", fb)
        for _env_key, _attr in (("BH_AUTH_LOGIN_URL", "login_url"), ("BH_AUTH_FIREBASE_KEY", "firebase_key")):
            _v = str(getattr(ctx, _attr, "") or "").strip()
            if _v:
                env_map.setdefault(_env_key, _v)
        if env_map:
            self.runner.set_extra_env_overrides(env_map)

    def _limits_payload(self) -> dict[str, Any]:
        """Return explicit operator-set time/iteration limits for UI display (empty when unlimited)."""
        parts: list[str] = []
        if self.max_hours is not None and self.max_hours > 0:
            hrs_str = f"{self.max_hours:g}h"
            parts.append(hrs_str)
        if self.max_iterations is not None and self.max_iterations > 0:
            parts.append(f"{self.max_iterations} iters")
        if self.explicit_max_steps is not None and self.explicit_max_steps > 0:
            parts.append(f"{self.explicit_max_steps} steps")
        return {
            "max_hours": self.max_hours,
            "max_iterations": self.max_iterations,
            "max_steps": self.explicit_max_steps,
            "has_limits": bool(parts),
            "limits_label": " · ".join(parts),
        }

    def get_activity_snapshot(self) -> dict[str, Any]:
        mission_elapsed = (
            round(max(0.0, time.monotonic() - self.started_monotonic), 1)
            if self.started_monotonic > 0
            else 0.0
        )
        limits = self._limits_payload()
        return {
            **self.current_activity,
            "status": self.status.value,
            "step_num": self.step_num,
            "iterations": self.iterations_counted,
            "iteration_floor": self.config.mission.min_iterations,
            "iteration_ceiling": self.max_iterations,
            "wave": self.current_wave,
            "phase_elapsed_s": round(max(0.0, time.monotonic() - self._activity_started_mono), 1),
            "mission_elapsed_s": mission_elapsed,
            **limits,
        }

    # --- Live Operator Controls ---
    def steer(self, operator_message: str) -> dict[str, Any]:
        """Inject a live corrective instruction and immediately adapt the running mission.

        1. Records the instruction in `_steering_hints`, mission chat history, and Event Log.
        2. Detects "stop/avoid/skip <tool>" directives -> adds TOOL_AVOID negative constraints
           so the mission immediately stops running those tools.
        3. Inserts a top-priority (125.0) operator-directed hypothesis so the very next loop
           iteration acts on the operator's correction instead of burying it in the queue.
        """
        msg = (operator_message or "").strip()
        if not msg:
            return {"ok": False, "summary": "Empty steering message ignored."}

        self._steering_hints.append(msg)
        self.store.add_chat_message(self.mission_id, "operator", msg)

        low = msg.lower()
        avoided_tools: list[str] = []
        # Detect explicit stop/avoid/skip tool directives
        known_tools = (
            "trivy", "nmap", "sqlmap", "nuclei", "http_probe", "httpx", "ffuf",
            "arjun", "dalfox", "auth_fuzz", "surface_intel", "side_door_probe",
            "api_exhaustion", "netexec", "smbmap", "testssl", "strix", "shannon",
        )
        if any(neg in low for neg in ("stop ", "don't ", "dont ", "do not ", "avoid ", "skip ", "no more ", "quit ")):
            for t in known_tools:
                if re.search(rf"\b{re.escape(t)}\b", low):
                    avoided_tools.append(t)
                    self.store.add_constraint(
                        self.mission_id,
                        scope_key="*",
                        constraint_type="TOOL_AVOID",
                        pattern=t,
                        remediation=f"Operator explicitly instructed to avoid/stop using '{t}': {msg[:180]}",
                    )

        # Infer the best target layer for the operator's corrective hypothesis,
        # ignoring tool names that the operator explicitly asked to STOP/AVOID.
        scrubbed_low = low
        for avoided in avoided_tools:
            scrubbed_low = re.sub(rf"\b{re.escape(avoided)}\b", "", scrubbed_low)

        focus_layer = "web_probe"
        if any(k in scrubbed_low for k in ("auth_fuzz", "tier", "pro", "lite", "bola", "idor", "mass_assign", "privilege", "escalat", "account", "login", "jwt", "session", "logic")):
            focus_layer = "auth_fuzz"
        elif any(k in scrubbed_low for k in ("js_reverse", "bundle", "sourcemap", "webpack", "next", "chunk")):
            focus_layer = "web_spa"
        elif any(k in scrubbed_low for k in ("api", "endpoint", "graphql", "rest", "swagger", "openapi", "arjun", "parameter", "ffuf")):
            focus_layer = "web_recon"
        elif any(k in scrubbed_low for k in ("sqli", "sqlmap", "injection")):
            focus_layer = "web_sqli"
        elif any(k in scrubbed_low for k in ("nuclei", "cve")):
            focus_layer = "web_cve"
        elif any(k in scrubbed_low for k in ("side_door", "portal", "admin", "subdomain")):
            focus_layer = "side_door"
        elif any(k in scrubbed_low for k in ("strix", "shannon", "deep")):
            focus_layer = "deep_exploit"

        # Add a top-priority operator-directed hypothesis so the VERY NEXT iteration acts on it!
        hyp_id = self.store.add_hypothesis(
            self.mission_id,
            title=f"Operator Correction: {msg[:120]}",
            component=f"operator-steer-{focus_layer}",
            layer=focus_layer,
            priority=125.0,
            rationale=f"Direct live operator correction: {msg[:500]}",
            max_attempts=3,
        )

        adaptations = [f"queued top-priority hypothesis #{hyp_id} (layer `{focus_layer}`, priority `125`)"]
        if avoided_tools:
            adaptations.append(f"blocked tool(s): {', '.join(f'`{t}`' for t in avoided_tools)}")

        summary = (
            f"Operator correction applied to active mission `{self.mission_id}`: "
            + "; ".join(adaptations)
            + ". Taking effect on the very next iteration."
        )
        self.store.add_chat_message(self.mission_id, "system", summary)
        if self.event_logger:
            self.event_logger.info(
                EventCategory.ORCHESTRATOR,
                "OPERATOR_STEER",
                summary,
                mission_id=self.mission_id,
                component="orchestrator",
                details={"message": msg[:300], "hypothesis_id": hyp_id, "focus_layer": focus_layer, "avoided_tools": avoided_tools},
            )
        return {
            "ok": True,
            "hypothesis_id": hyp_id,
            "focus_layer": focus_layer,
            "avoided_tools": avoided_tools,
            "summary": summary,
        }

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

    def stop(self, *, reason: str = "stop_requested") -> None:
        if not self._stop_requested:
            self._stop_reason = reason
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
        set_mission_context(self.mission_id)  # bind LLM decision ledger entries to this mission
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
        self.explicit_max_steps = max_steps if (max_steps is not None and max_steps > 0) else None
        max_seconds: float | None = (
            self.max_hours * 3600.0
            if (self.max_hours is not None and self.max_hours > 0)
            else None
        )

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

    async def _phase0_profile_and_cover(self) -> None:
        """Phase 0: document target architecture/tech stack, then build the coverage matrix.

        Skipped entirely on resume (valid ``target_profile.json`` is the marker) and when
        ``mission.profiling_enabled`` is false. Runs through the ToolRunner so ScopeGuard,
        ResourceGuard and evidence hashing remain enforced.
        """
        if not self.config.mission.profiling_enabled:
            return
        if TargetProfiler.load_existing(self.mission_dir) is not None:
            self.target_profile = TargetProfile.load_existing(self.target, self.mission_dir) or self.target_profile
            if not self.coverage.rows(self.mission_id):
                profile = TargetProfiler.load_existing(self.mission_dir) or {}
                self.coverage.initialize(
                    self.mission_id,
                    target_kind=str(profile.get("kind", "host")),
                    command_type=self.command_type,
                    evidence={"ports": profile.get("open_ports") or []},
                )
                self.planner.seed_from_coverage(
                    self.mission_id, target=self.target, max_attempts=self.config.mission.max_hypothesis_attempts
                )
            return
        # Phase 0a: Check all existing knowns (bounty brief, attached .md files, existing vault profile)
        bounty_ctx = self.bounty_context or self._intake_bounty_knowledge()
        existing_vault_prof = (
            self.profile_library.get_profile(self.target) if self.profile_library is not None else None
        )
        await self._set_activity(
            "INTAKE_ANALYSIS",
            (
                f"Phase 0a: reviewed known intelligence for {self.target} "
                f"(bounty={bounty_ctx.bounty_id or 'standalone'}, "
                f"qualifying_criteria={len(bounty_ctx.qualifying_findings)}, "
                f"guardrails={len(bounty_ctx.must_not_do)}, "
                f"existing_profile={'yes' if existing_vault_prof else 'no'})."
            ),
        )
        if bounty_ctx.has_bounty_rules or existing_vault_prof is not None:
            intake_msg = (
                f"Phase 0a Intake complete for `{self.target}`: "
                f"bounty `{bounty_ctx.bounty_id or 'attached .md'}` "
                f"({len(bounty_ctx.qualifying_findings)} qualifying criteria, "
                f"{len(bounty_ctx.must_not_do)} Must-Not-Do guardrails, "
                f"{len(bounty_ctx.test_accounts)} test account(s), "
                f"prior vault profile: {'found' if existing_vault_prof else 'none'})."
            )
            self.store.add_chat_message(self.mission_id, "system", intake_msg)
            await self._emit_ui("chat", {"role": "system", "content": intake_msg})

        # Phase 0b: Initial profiling & creation of initial target .md profile
        await self._set_activity(
            "PROFILING",
            f"Phase 0b: initial profiling of {self.target} (architecture + tech stack) to create initial .md profile...",
        )
        profiler = TargetProfiler(
            store=self.store,
            runner=self.runner,
            adapters=self.adapters,
            router=self.router,
            event_logger=self.event_logger,
            on_ui_event=self.on_ui_event,
        )

        def _next_step() -> int:
            self.step_num += 1
            return self.step_num

        max_prof_parallel = 1
        try:
            snap = self.resource_guard.sample_memory()
            if snap.state == ResourceState.GREEN:
                max_prof_parallel = min(3, max(1, self.resource_guard.max_concurrency(snap)))
        except Exception:
            max_prof_parallel = 1

        profile, steps_used = await profiler.profile(
            mission_id=self.mission_id,
            target=self.target,
            target_kind=self.target_kind,
            mission_dir=self.mission_dir,
            next_step=_next_step,
            max_parallel=max_prof_parallel,
        )
        self.target_profile = TargetProfile.load_existing(self.target, self.mission_dir)
        # Update permanent per-target Markdown profile library & feed it into planning context
        if self.profile_library is not None:
            saved_prof = self.profile_library.upsert_initial_profile(
                self.target,
                kind=self.target_kind,
                mission_id=self.mission_id,
                profile_dict=profile,
                tools_used=list(profile.get("tools_used") or []),
                available_tools=set(self.adapters.list_tools()),
                operator_attachments=self.operator_attachments,
                operator_notes=self.additional_context,
                bounty_id=self.bounty_id,
            )
            self.profile_id = str(saved_prof.get("profile_id") or "")
            plan_ctx = self.profile_library.build_planning_context(self.target)
            if plan_ctx:
                self.context_compiler.rolling_brief = (
                    (self.context_compiler.rolling_brief + "\n\n" + plan_ctx).strip()
                    if self.context_compiler.rolling_brief
                    else plan_ctx
                )
            await self._emit_ui(
                "profile_library_updated",
                {
                    "slug": saved_prof["slug"],
                    "profile_id": self.profile_id,
                    "target": saved_prof["target"],
                    "last_updated": saved_prof["last_updated"],
                    "selected_tools": saved_prof.get("selected_tools") or [],
                    "selected_harnesses": saved_prof.get("selected_harnesses") or [],
                },
            )

        # Phase 0c: Multi-round iterative plan & tooling refinement BEFORE execution starts
        plan_rounds = max(1, int(getattr(self.config.mission, "planning_iterations", 3)))
        refiner = BountyPlanRefiner(router=self.router, brain=self.brain)
        # Publish the provable mission facts once before planning and again before every exec:
        # the planner must see the same reality the runner will act on.
        runtime_facts = self._runtime_facts()
        self.runner.runtime_facts = runtime_facts
        self.planner.runtime_facts = runtime_facts
        tool_catalog_text = format_tool_catalog_for_prompt(
            self.adapters,
            target_kind=self.target_kind,
            check_availability=self.planner.check_tool_availability,
            max_tools=45,
            runtime_facts=runtime_facts,
        )

        async def _on_plan_round(rec: PlanIterationRecord) -> None:
            await self._set_activity(
                "PLAN_REFINEMENT",
                (
                    f"Phase 0c Planning Round {rec.round_num}/{plan_rounds} ({rec.stage}, "
                    f"score {rec.quality_score}/100): "
                    f"{(rec.improvements_applied[0] if rec.improvements_applied else 'refining plan & tooling')}..."
                ),
            )
            await self._emit_ui("plan_refinement_round", rec.to_dict())

        self.assessment_plan = await refiner.refine_plan(
            target=self.target,
            target_kind=self.target_kind,
            initial_profile=profile,
            bounty_ctx=bounty_ctx,
            existing_profile=existing_vault_prof,
            available_tools=set(self.adapters.list_tools()),
            tool_catalog_text=tool_catalog_text,
            workflow=self.command_type,
            profile_id=self.profile_id,
            mission_dir=self.mission_dir,
            rounds=plan_rounds,
            on_round=_on_plan_round,
        )
        import json as _json

        (self.mission_dir / "assessment_plan.json").write_text(
            _json.dumps(self.assessment_plan.to_dict(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        (self.mission_dir / "assessment_plan.md").write_text(
            self.assessment_plan.to_markdown(),
            encoding="utf-8",
        )
        if self.profile_library is not None:
            updated_prof = self.profile_library.apply_refined_plan(
                self.target,
                mission_id=self.mission_id,
                plan_dict=self.assessment_plan.to_dict(),
            )
            if updated_prof is not None:
                await self._emit_ui(
                    "profile_library_updated",
                    {
                        "slug": updated_prof["slug"],
                        "profile_id": updated_prof.get("profile_id", self.profile_id),
                        "target": updated_prof["target"],
                        "last_updated": updated_prof["last_updated"],
                        "selected_tools": updated_prof.get("selected_tools") or [],
                        "selected_harnesses": updated_prof.get("selected_harnesses") or [],
                    },
                )
        plan_summary = self.assessment_plan.to_prompt_summary()
        if plan_summary:
            self.context_compiler.rolling_brief = (
                (self.context_compiler.rolling_brief + "\n\n" + plan_summary).strip()
                if self.context_compiler.rolling_brief
                else plan_summary
            )
        await self._emit_ui("assessment_plan_ready", self.assessment_plan.to_dict())

        self.coverage.initialize(
            self.mission_id,
            target_kind=self.target_kind,
            command_type=self.command_type,
            evidence={"ports": profile.get("open_ports") or []},
        )
        # Apply policy exclusions from the refined plan before seeding hypotheses
        excluded_reasons = self.assessment_plan.excluded_layer_reasons
        if excluded_reasons:
            for row in self.coverage.rows(self.mission_id):
                rlayer = str(row.get("layer") or "")
                if rlayer in excluded_reasons:
                    self.store.update_coverage_area(
                        self.mission_id,
                        str(row["area_key"]),
                        status="NOT_APPLICABLE",
                        reason=excluded_reasons[rlayer],
                    )

        seeded = self.planner.seed_from_coverage(
            self.mission_id, target=self.target, max_attempts=self.config.mission.max_hypothesis_attempts
        )
        # Seed high-priority CVE exploitation hypotheses directly from Phase-0 deep_profiler findings!
        known_cves = list(profile.get("known_cves") or [])
        for cve in known_cves[:8]:
            cid = str(cve.get("id") or "").strip()
            pkg = str(cve.get("package") or "").strip()
            ver = str(cve.get("version") or "").strip()
            sev = str(cve.get("severity") or "MEDIUM").upper()
            rtools = ", ".join(cve.get("recommended_tools") or ["nuclei"])
            if not cid:
                continue
            prio = 100 if sev == "CRITICAL" else (95 if sev == "HIGH" else 82)
            self.store.add_hypothesis(
                self.mission_id,
                component=f"cve-{cid.lower()}",
                layer="web_cve",
                title=f"Exploit known {sev} advisory {cid} in {pkg}@{ver} ({rtools})",
                rationale=(
                    f"Phase-0 deep_profiler fingerprinted {pkg}=={ver} and matched OSV.dev {cid}: "
                    f"{str(cve.get('summary') or '')[:180]}. Verify exploitability for bounty PoC."
                ),
                priority=prio,
                max_attempts=self.config.mission.max_hypothesis_attempts,
                area_key="area-web-cve",
            )
            seeded += 1

        # Ensure deep secondary AI pentest harness (strixctl) is scheduled when installed on this host
        if self.target_kind == "url":
            strix_adapter = self.adapters.get("strixctl")
            if strix_adapter.binary_available(self.config.paths.resolve_tools_root()):
                existing_layers = {str(h.get("layer") or "") for h in self.store.list_hypotheses(self.mission_id)}
                if "deep_exploit" not in existing_layers:
                    self.store.add_hypothesis(
                        self.mission_id,
                        component="strix-deep-exploit",
                        layer="deep_exploit",
                        title=f"Orchestrate Strix multi-agent AI pentest harness on {self.target}",
                        rationale=(
                            "Hand deep multi-step browser/API exploitation & chaining to the installed Strix "
                            "autonomous secondary harness to validate complex bounty-qualifying attack chains."
                        ),
                        priority=88,
                        max_attempts=3,
                        area_key="area-deep-exploit",
                    )
                    seeded += 1

        # Apply reward-optimized layer priority boosts from the iteratively refined plan
        prio_overrides = self.assessment_plan.layer_priority_overrides
        if prio_overrides:
            for h in self.store.list_hypotheses(self.mission_id):
                hlayer = str(h.get("layer") or "")
                if hlayer in prio_overrides:
                    self.store.update_hypothesis(int(h["id"]), priority=prio_overrides[hlayer])

        snap = self.coverage.snapshot(self.mission_id)
        top_layers_str = ", ".join(
            f"`{x['layer']}`" for x in self.assessment_plan.prioritized_layers[:5]
        )
        msg = (
            f"Phase 0 complete ({steps_used} profiling step(s) + {self.assessment_plan.rounds_completed} iterative planning rounds): "
            f"coverage matrix has {snap['counts']['open']} applicable area(s) ({snap['counts']['not_applicable']} excluded/N/A), "
            f"{len(seeded)} hypothesis(ies) seeded. Top prioritized layers: {top_layers_str or 'default'}. "
            f"Selected {len(self.assessment_plan.selected_tools)} tool(s) & "
            f"{len(self.assessment_plan.selected_harnesses)} secondary harness(es). Starting execution now."
        )
        self.store.add_chat_message(self.mission_id, "system", msg)
        await self._emit_ui("chat", {"role": "system", "content": msg})
        await self._emit_ui(
            "coverage_update",
            {"mission_id": self.mission_id, **snap},
        )

    def _record_ledger(self, *, hypothesis: dict[str, Any], action_tool: str, action_args: list[str], result: Any, eval_rep: Any) -> None:
        """Append one Karpathy-style results.tsv row per counted iteration."""
        safe_variation = " ".join(redact_cli_args(action_args))[:60]
        self.ledger.append(
            iteration=self.iterations_counted,
            wave=self.current_wave,
            phase="WAVE" if self.current_wave > 1 else "BASELINE",
            layer=str(hypothesis.get("layer") or ""),
            component=str(hypothesis.get("component") or ""),
            tool=action_tool,
            variation=safe_variation,
            outcome=eval_rep.outcome_class.value,
            info_gain=eval_rep.info_gain_score,
            decision=eval_rep.ratchet_decision.value,
            duration_s=float(getattr(result, "duration_s", 0.0) or 0.0),
            lesson=redact_secrets_in_text(eval_rep.lesson_learned or ""),
        )

    def _absorb_iteration(
        self,
        *,
        hypothesis: dict[str, Any],
        action_tool: str,
        action_args: list[str],
        result: Any,
        eval_rep: Any,
    ) -> None:
        """KEEP => enrich TargetProfile; DISCARD => remember the failure as a typed constraint."""
        layer = str(hypothesis.get("layer") or "")
        decision = eval_rep.ratchet_decision.value
        if self.target_profile is not None:
            new_labels = self.target_profile.update_from_result(
                result,
                layer=layer,
                variation_id=" ".join(action_args)[:60],
                decision=decision,
            )
            self.target_profile.save()
            if new_labels:
                asyncio.ensure_future(
                    self._emit_ui(
                        "profile_updated",
                        {"new_discoveries": new_labels[:12], "wave": self.current_wave, "iteration": self.iterations_counted},
                    )
                )

        if decision == "KEEP":
            self._layer_discard_streak[layer] = 0
            return

        streak = self._layer_discard_streak.get(layer, 0) + 1
        self._layer_discard_streak[layer] = streak
        derived = derive_negative_constraint(
            outcome_class=eval_rep.outcome_class.value,
            error_kind=str(getattr(result, "error_kind", "") or ""),
            args=action_args,
            summary=str(getattr(result, "summary_text", "") or ""),
            tool=action_tool,
            stderr=str(getattr(result, "raw_stderr", "") or ""),
            stdout=str(getattr(result, "raw_stdout", "") or ""),
        )
        if derived is not None:
            ctype, pattern, remediation = derived
            c_scope = "*" if ctype == "AUTH_WALL" else str(hypothesis.get("component") or "*")
            is_new = self.store.add_constraint(
                self.mission_id,
                scope_key=c_scope,
                constraint_type=ctype,
                pattern=pattern,
                remediation=remediation,
            )
            if is_new and self.event_logger:
                self.event_logger.info(
                    EventCategory.LEARNING,
                    "NEGATIVE_CONSTRAINT_ADDED",
                    f"{ctype} [{pattern}] :: {remediation}",
                    mission_id=self.mission_id,
                    component=str(hypothesis.get("component") or ""),
                )
            if is_new:
                asyncio.ensure_future(
                    self._emit_ui(
                        "constraint_added",
                        {"constraint_type": ctype, "pattern": pattern, "remediation": remediation, "iteration": self.iterations_counted},
                    )
                )
        # Layer pivot: N straight discards on one layer => mark it DEAD_VECTOR so the
        # planner deprioritizes it and the loop pivots to the next coverage area.
        if streak >= self.config.mission.layer_stagnation_pivot_tries:
            self.store.add_constraint(
                self.mission_id,
                scope_key="*",
                constraint_type="DEAD_VECTOR",
                pattern=layer,
                remediation=f"{streak} straight discards on layer '{layer}'; pivot to another coverage area/tier.",
            )
            self._layer_discard_streak[layer] = 0
            if self.event_logger:
                self.event_logger.info(
                    EventCategory.LEARNING,
                    "LAYER_PIVOT",
                    f"Layer '{layer}' pivoted after {streak} straight discards (DEAD_VECTOR).",
                    mission_id=self.mission_id,
                    component="orchestrator",
                )
            asyncio.ensure_future(
                self._emit_ui("layer_pivot", {"layer": layer, "streak": streak, "iteration": self.iterations_counted})
            )

    def _deep_loop_sections(self) -> list[str]:
        """Coverage matrix + iteration counter injected into every compiled context."""
        sections: list[str] = []
        floor = self.config.mission.min_iterations
        lines = self.coverage.context_lines(self.mission_id)
        if lines:
            sections.append(
                "## Coverage Matrix (check areas one by one; escalate tiers when shallow)\n"
                + lines
                + f"\nIterations: {self.iterations_counted}/{floor} (floor), wave {self.current_wave}. "
                "Every area must reach >=3 tries at escalating technique tiers before being called covered."
            )
        constraints = self.store.list_constraints(self.mission_id)
        if constraints:
            sections.append(
                "## Typed Negative Constraints (violations waste iterations)\n"
                + "\n".join(f"- [{c['constraint_type']}] {c['pattern'] or c['scope_key']}: {c['remediation']}" for c in constraints[:12])
            )
        return sections

    def _bounty_goal_summary(self) -> str:
        """Compact North Star summary reminding the AI agent of financial bounty criteria & rules."""
        ctx = self.bounty_context
        if ctx is None or not ctx.has_bounty_rules:
            return (
                f"Target: {self.target}. Objective: discover and deterministically verify high-impact "
                "security vulnerabilities by chaining discoveries across all accessible tools and secondary harnesses."
            )
        parts = [
            f"Bounty Program: {ctx.bounty_id or 'Attached Brief'} — {ctx.program_name or self.target}",
            f"Financial Reward Range: {ctx.reward_summary or 'See qualifying tiers'}",
        ]
        if ctx.qualifying_findings:
            parts.append("Qualifying Vulnerability Categories (END GOAL): " + "; ".join(ctx.qualifying_findings[:8]))
        if ctx.test_accounts:
            parts.append(f"Operator-Provided Test Accounts: {len(ctx.test_accounts)} available — leverage for authenticated BOLA/IDOR/privilege checks.")
        if ctx.must_not_do:
            parts.append("STRICT Must-Not-Do Guardrails: " + "; ".join(ctx.must_not_do[:6]))
        return "\n".join(parts)

    def _chainable_discoveries(self, limit: int = 15) -> list[str]:
        """Collect previous findings, endpoints, params, and assets to chain follow-up checks onto."""
        items: list[str] = []
        for f in self.store.list_findings(self.mission_id)[-6:]:
            items.append(
                f"VERIFIED [{f.get('severity')}] {f.get('title')} on {f.get('affected_asset')} ({f.get('verifier_type')})"
            )
        for a in self.store.list_assets(self.mission_id)[-12:]:
            atype = str(a.get("type") or "asset")
            ident = str(a.get("identifier") or "")
            if ident:
                items.append(f"{atype}: {ident}")
        if self.target_profile is not None:
            pdata = getattr(self.target_profile, "data", None) or {}
            for ep in (pdata.get("endpoints") or [])[:6]:
                s = f"endpoint: {ep}"
                if s not in items:
                    items.append(s)
            for t in (pdata.get("tech_stack") or [])[:6]:
                s = f"tech: {t}"
                if s not in items:
                    items.append(s)
        return items[:limit]

    async def _stagnation_limit_reached(self) -> None:
        """Livelock guard notice: wave-escalation budget exhausted without counted progress."""
        cap_msg = (
            f"Stagnation escalation cap reached ({self._stagnation_escalations}/"
            f"{self.config.mission.max_stagnation_escalations}) with only "
            f"{self.iterations_counted} counted iterations; moving to reporting."
        )
        if self.event_logger:
            self.event_logger.warning(
                EventCategory.ORCHESTRATOR,
                "STAGNATION_ESCALATION_LIMIT",
                cap_msg,
                mission_id=self.mission_id,
                component="orchestrator",
                details={
                    "escalations": self._stagnation_escalations,
                    "iterations_counted": self.iterations_counted,
                    "global_zero_signal_streak": self.global_zero_signal_streak,
                },
            )
        self.store.add_chat_message(self.mission_id, "agent", cap_msg)

    async def _escalate_wave(self, *, reason: str) -> list[int]:
        """Adaptive wave: synthesize the next hypothesis batch from everything learned so far."""
        self._stagnation_escalations += 1
        self.current_wave += 1
        self.runner.reset_replay_allowance()  # wave knowledge changed: re-tests become new experiments
        under: list[str] = []
        for row in self.coverage.rows(self.mission_id):
            if str(row["status"]) in ("COVERED", "NOT_APPLICABLE", "CLOSED"):
                continue
            layer = str(row["layer"])
            if layer not in under:
                under.append(layer)
        ids = await self.planner.synthesize_wave(
            self.mission_id,
            target=self.target,
            wave=self.current_wave,
            profile_summary=self.target_profile.to_prompt_summary() if self.target_profile is not None else "",
            ledger_tail=self.ledger.top_keeps(5),
            undercovered_layers=under,
            bounty_goal_summary=self._bounty_goal_summary(),
            prior_findings=self.store.list_findings(self.mission_id)[-8:],
            target_kind=self.target_kind,
            min_tries_per_area=self.config.mission.min_tries_per_area,
            max_tier=self.config.mission.max_technique_tiers,
        )
        msg = (
            f"Wave {self.current_wave} synthesized ({reason}): {len(ids)} new/queued hypothesis(ies), "
            f"{self.iterations_counted}/{self.config.mission.min_iterations} iterations so far."
        )
        if self.event_logger:
            self.event_logger.info(
                EventCategory.ORCHESTRATOR,
                "WAVE_SYNTHESIZED",
                msg,
                mission_id=self.mission_id,
                component="orchestrator",
                details={"wave": self.current_wave, "reason": reason, "hypothesis_ids": ids, "undercovered_layers": under},
            )
        self.store.add_chat_message(self.mission_id, "system", msg)
        await self._emit_ui("wave_synthesized", {"wave": self.current_wave, "reason": reason, "hypothesis_ids": ids})
        return ids

    def _bounty_earned(self, verified: list[Any]) -> bool:
        """Return True once a bounty-qualifying finding has been proved in this mission."""
        if self.bounty_reports_created:
            return True
        has_bounty_program = bool(
            self.bounty_report_library is not None
            and self.bounty_context is not None
            and self.bounty_context.has_bounty_rules
        )
        if not has_bounty_program and any(
            getattr(getattr(f, "tier", None), "value", "") == "TIER_A" for f in (verified or [])
        ):
            return True
        return False

    async def _run_loop(self, *, max_steps: int | None, max_seconds: float | None) -> dict[str, Any]:
        steps_executed = 0
        waiting_for_ram = False
        termination_reason = ""

        # ---- Phase 0: Target profiling + coverage matrix (deterministic prerequisite) ----
        await self._phase0_profile_and_cover()

        while not self._stop_requested:
            # Wait if paused (operator pause or PAUSED_LOW_RAM)
            await self._pause_event.wait()
            if self._stop_requested:
                break

            if max_seconds is not None and (time.monotonic() - self.started_monotonic) >= max_seconds:
                termination_reason = "time_limit"
                self.store.add_chat_message(
                    self.mission_id,
                    "agent",
                    f"Operator-set wall-clock time limit ({self.max_hours:g}h) reached; moving to reporting.",
                )
                break
            if max_steps is not None and steps_executed >= max_steps:
                termination_reason = "step_limit"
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
                if hyp is None and (
                    self.max_iterations is None
                    or self.iterations_counted < self.config.mission.min_iterations
                ):
                    # Strategy escalation (Karpathy loop): when unlimited (until bounty earned)
                    # or below the iteration floor, synthesize a deeper wave rather than stopping.
                    if self._stagnation_escalations >= self.config.mission.max_stagnation_escalations:
                        await self._stagnation_limit_reached()
                        break
                    requeued = await self._escalate_wave(
                        reason=(
                            "queue drained — escalating wave until bounty is earned"
                            if self.max_iterations is None
                            else "queue drained below iteration floor"
                        )
                    )
                    if not requeued:
                        # All layers may have been marked DEAD_VECTOR in earlier waves;
                        # reset stale DEAD_VECTOR locks so deeper tiers / sub-harnesses can run.
                        cleared = self.store.clear_constraints_by_type(self.mission_id, "DEAD_VECTOR")
                        self._layer_discard_streak.clear()
                        self._layer_dup_streak.clear()
                        if cleared > 0:
                            requeued = await self._escalate_wave(
                                reason=f"reset {cleared} exhausted layer(s) to try deeper techniques"
                            )
                    if requeued:
                        self.global_zero_signal_streak = 0
                        continue
                if hyp is None:
                    termination_reason = "queue_exhausted"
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
                extra_sections=self._deep_loop_sections(),
                target_profile_summary=self.target_profile.to_prompt_summary() if self.target_profile is not None else None,
                results_tail=self.ledger.read_rows(limit=15),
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
                bounty_goal_summary=self._bounty_goal_summary(),
                chainable_discoveries=self._chainable_discoveries(),
                workflow=self.command_type,
                target_kind=self.target_kind,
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
            # Prevent spamming duplicate detached Strix launches while a run is already active
            if (
                action.tool in ("strixctl", "strix")
                and self._detached_strix_started
                and (not action.args or str(action.args[0]).strip().lower() == "start")
            ):
                action.args = ["status"]

            steps_executed += 1
            await self._set_activity(
                "EXECUTING_TOOL",
                f"Running {action.tool} {' '.join(action.args)} against {action.target}...",
                tool=action.tool,
                hypothesis_id=hid,
            )
            self.runner.runtime_facts = self._runtime_facts()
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
                self.global_zero_signal_streak += 1
                self.store.update_hypothesis(hid, attempts=attempts, status="EXHAUSTED" if attempts >= int(hyp["max_attempts"]) else "PENDING")
                self.store.add_lesson(
                    self.mission_id,
                    scope_key=action.component,
                    lesson_text=(
                        f"Avoid repeating '{action.tool}' with args {redact_cli_args(action.args)[:6]} on '{action.target}' "
                        f"({result.summary_text}); pivot to a different tool, endpoint, or technique."
                    ),
                )
                dup_layer = str(hyp.get("layer") or "")
                if dup_layer:
                    dup_streak = self._layer_dup_streak.get(dup_layer, 0) + 1
                    self._layer_dup_streak[dup_layer] = dup_streak
                    if dup_streak >= self.config.mission.layer_stagnation_pivot_tries:
                        # The layer's technique genealogy is exhausted at its tier ceiling:
                        # close its areas and blacklist the layer so the below-floor requeue
                        # moves on instead of livelocking on identical duplicate commands.
                        self._layer_dup_streak[dup_layer] = 0
                        closed = self.coverage.mark_layer_saturated(
                            self.mission_id,
                            dup_layer,
                            reason=(
                                f"duplicate-guard saturation: {dup_streak} consecutive identical commands "
                                f"at tier ceiling in layer {dup_layer}"
                            ),
                        )
                        if closed:
                            self.store.add_constraint(
                                self.mission_id,
                                scope_key=dup_layer,
                                constraint_type="DEAD_VECTOR",
                                pattern=dup_layer,
                                remediation="Deeper tiers reproduce identical commands; pivot to other layers or wave follow-ups.",
                            )
                            await self._emit_ui(
                                "layer_pivot",
                                {"layer": dup_layer, "reason": "duplicate-guard saturation", "areas_closed": closed},
                            )
                continue

            if special == "DEFERRED_RAM":
                self.store.update_hypothesis(hid, status="PENDING")
                await asyncio.sleep(0.05)
                continue

            if special in ("TOOL_UNAVAILABLE", "WAF_COOLDOWN", "PRECONDITION_UNMET"):
                # Synthetic fast-skip: no process was spawned. Charge the hypothesis attempt
                # (drives it toward EXHAUSTED so the planner moves on) but do NOT count a
                # campaign iteration or register coverage for a skip that never touched the wire.
                skip_attempts = int(hyp["attempts"]) + 1
                self.store.update_hypothesis(
                    hid, attempts=skip_attempts,
                    status="EXHAUSTED" if skip_attempts >= int(hyp["max_attempts"]) else "PENDING",
                )
                continue

            # 6. DETERMINISTIC VERIFY + EVALUATE, LOG & LEARN (The Ratchet)
            await self._set_activity(
                "EVALUATING",
                f"Evaluating {action.tool} output ({result.duration_s:.1f}s) and distilling lesson...",
                tool=action.tool,
                hypothesis_id=hid,
            )
            verified, verifier_rejections = self.verifier.verify_result_detailed(
                result,
                hypothesis_id=hid,
                mission_id=self.mission_id,
                mission_dir=str(self.store.mission_dir),
            )
            if self.event_logger:
                self.event_logger.debug(
                    EventCategory.VERIFIER,
                    "VERIFY_CHECK",
                    f"Deterministic verifier on {action.tool} result (step {self.step_num}) -> {len(verified)} finding(s)",
                    mission_id=self.mission_id,
                    component=action.component,
                    details={
                        "tool": action.tool,
                        "error_kind": result.error_kind,
                        "findings": [vf.title for vf in verified][:10],
                        "rejected": verifier_rejections[:10],
                        "artifact": result.artifact_path,
                    },
                )
                if not verified:
                    # INFO-visible trace so zero-finding verifier passes are still auditable.  The
                    # reasons matter: "the rule ran and the evidence missed it" and "this tool has no
                    # rule at all" need opposite follow-ups, and only the verifier can tell them apart.
                    self.event_logger.info(
                        EventCategory.VERIFIER,
                        "VERIFY_NO_FINDINGS",
                        f"Verifier on {action.tool} result (step {self.step_num}) found 0 findings (error_kind={result.error_kind or 'none'})",
                        mission_id=self.mission_id,
                        component=action.component,
                        details={
                            "tool": action.tool,
                            "error_kind": result.error_kind,
                            "candidates": len(result.candidate_findings),
                            "rejections": verifier_rejections[:10],
                        },
                    )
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
            proven = eval_rep.outcome_class in (OutcomeClass.PROOF_A, OutcomeClass.PROOF_B)
            self.iterations_counted += 1
            if action.tool in ("strixctl", "strix") and isinstance(result.signals, dict):
                if result.signals.get("strix_started") or result.signals.get("strix_already_running"):
                    self._detached_strix_started = True
                elif (
                    result.signals.get("strix_status") in ("completed", "failed", "timeout", "stopped", "no_run")
                    and result.signals.get("strix_collected") is not None
                ):
                    self._detached_strix_started = False
            self._layer_dup_streak[str(hyp.get("layer") or "")] = 0
            self.coverage.register_try(
                self.mission_id,
                layer=str(hyp["layer"]),
                tier=int(hyp.get("tier") or 1),
                proven=proven,
            )
            self._record_ledger(
                hypothesis=hyp,
                action_tool=action.tool,
                action_args=list(action.args),
                result=result,
                eval_rep=eval_rep,
            )
            self._absorb_iteration(
                hypothesis=hyp,
                action_tool=action.tool,
                action_args=list(action.args),
                result=result,
                eval_rep=eval_rep,
            )
            # Finding-to-finding chaining: when a KEEP try yields fresh discoveries or findings,
            # let the LLM chain targeted follow-up hypotheses toward a bounty-qualifying finding.
            if eval_rep.ratchet_decision.value == "KEEP":
                fresh_leads: list[str] = []
                for vf in verified:
                    fresh_leads.append(f"VERIFIED [{vf.severity.value}] {vf.title} on {vf.affected_asset}")
                for cf in (result.candidate_findings or [])[:4]:
                    if isinstance(cf, dict):
                        fresh_leads.append(f"CANDIDATE: {cf.get('title') or cf.get('evidence') or str(cf)[:120]}")
                for ep in (result.discovered_endpoints or [])[:5]:
                    fresh_leads.append(f"ENDPOINT: {ep}")
                for prm in (result.discovered_params or [])[:4]:
                    fresh_leads.append(f"PARAM: {prm}")
                new_leads = [lead for lead in fresh_leads if lead not in self._chained_leads_seen]
                if (
                    new_leads
                    and self._chaining_calls < 16
                    and (self._chaining_calls == 0 or self.step_num - self._last_chained_step >= 12)
                ):
                    self._chained_leads_seen.update(new_leads)
                    self._last_chained_step = self.step_num
                    self._chaining_calls += 1
                    chained_ids = await self.planner.synthesize_chaining_followups(
                        self.mission_id,
                        target=self.target,
                        source_tool=action.tool,
                        discoveries=new_leads[:8],
                        bounty_goal_summary=self._bounty_goal_summary(),
                        target_kind=self.target_kind,
                    )
                    if chained_ids:
                        await self._emit_ui(
                            "finding_chain_synthesized",
                            {"source_tool": action.tool, "hypothesis_ids": chained_ids, "leads": new_leads[:6]},
                        )
            if self.profile_library is not None:
                inc_ports: list[dict[str, Any]] = []
                inc_stack: list[str] = []
                for asset in result.discovered_assets:
                    for p in asset.get("ports") or []:
                        if isinstance(p, dict):
                            inc_ports.append(p)
                    for t in asset.get("tech_stack") or []:
                        if t:
                            inc_stack.append(str(t))
                updated_prof = self.profile_library.record_increment(
                    self.target,
                    mission_id=self.mission_id,
                    tool_name=action.tool,
                    summary=eval_rep.lesson_learned or result.summary_text,
                    ports=inc_ports,
                    tech_stack=inc_stack,
                    endpoints=list(result.discovered_endpoints or []),
                    params=list(result.discovered_params or []),
                    waf=(
                        str(
                            (getattr(self.target_profile, "data", None) or {}).get("waf")
                            or getattr(self.target_profile, "waf", "")
                            or ""
                        )
                        if self.target_profile
                        else ""
                    ),
                    verified_findings=[vf.model_dump() for vf in verified],
                    candidate_findings=list(result.candidate_findings or []),
                    kind=self.target_kind,
                    bounty_id=self.bounty_id,
                )
                await self._emit_ui(
                    "profile_library_updated",
                    {
                        "slug": updated_prof["slug"],
                        "target": updated_prof["target"],
                        "last_updated": updated_prof["last_updated"],
                    },
                )
            if self.iterations_counted % 5 == 0:
                await self._emit_ui(
                    "coverage_update",
                    {
                        "mission_id": self.mission_id,
                        "iterations": self.iterations_counted,
                        "iteration_ceiling": self.max_iterations,
                        "wave": self.current_wave,
                        **self._limits_payload(),
                        **self.coverage.snapshot(self.mission_id),
                    },
                )
            if proven:
                self.store.update_hypothesis(hid, attempts=attempts, status="PROVEN")
                self.global_zero_signal_streak = 0
                for vf in verified:
                    msg = f"Verified {vf.tier.value} [{vf.severity.value}] {vf.title} on {vf.affected_asset} ({vf.verifier_type})"
                    if self.event_logger:
                        self.event_logger.info(
                            EventCategory.VERIFIER,
                            "FINDING_VERIFIED",
                            msg,
                            mission_id=self.mission_id,
                            component=action.component,
                            details={
                                "tier": vf.tier.value,
                                "severity": vf.severity.value,
                                "title": vf.title,
                                "affected_asset": vf.affected_asset,
                                "verifier_type": vf.verifier_type,
                                "proof_summary": str(vf.proof_summary or "")[:400],
                            },
                        )
                    self.store.add_chat_message(self.mission_id, "agent", msg, {"finding": vf.model_dump()})
                    await self._emit_ui("finding_verified", vf.model_dump())
                    if self.bounty_report_library is not None:
                        rpt_res = await self.bounty_report_library.create_finding_report(
                            finding=vf.model_dump(),
                            bounty_ctx=self.bounty_context,
                            mission_id=self.mission_id,
                            profile_id=self.profile_id,
                            tool_name=action.tool,
                            tool_args=list(action.args),
                            only_if_qualifies=True,
                            sync_remote=True,
                        )
                        if rpt_res.get("created") and isinstance(rpt_res.get("report"), dict):
                            rpt = rpt_res["report"]
                            self.bounty_reports_created.append(rpt)
                            rpt_msg = (
                                f"Generated submission-ready bounty finding report **`{rpt['report_id']}`** "
                                f"(`{rpt['qualification_status']}`, est. reward: `{rpt['estimated_reward_tier']}`) "
                                f"at `reports/{rpt['file_stem']}.md` in the vault."
                            )
                            self.store.add_chat_message(self.mission_id, "agent", rpt_msg)
                            await self._emit_ui("chat", {"role": "agent", "content": rpt_msg})
                            await self._emit_ui(
                                "bounty_report_created",
                                {
                                    "report_id": rpt["report_id"],
                                    "bounty_id": rpt.get("bounty_id", ""),
                                    "profile_id": rpt.get("profile_id", ""),
                                    "file_stem": rpt["file_stem"],
                                    "finding_title": rpt["finding_title"],
                                    "severity": rpt["severity"],
                                    "qualification_status": rpt["qualification_status"],
                                    "estimated_reward_tier": rpt["estimated_reward_tier"],
                                    "created_at": rpt["created_at"],
                                },
                            )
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

            if self.event_logger:
                self.event_logger.info(
                    EventCategory.ORCHESTRATOR,
                    "ITERATION_EVALUATED",
                    f"Iteration decision={eval_rep.ratchet_decision.value} outcome={eval_rep.outcome_class.value} "
                    f"hyp#{hid} {action.tool} gain={eval_rep.info_gain_score}",
                    mission_id=self.mission_id,
                    component=action.component,
                    details={
                        "step_num": self.step_num,
                        "hypothesis_id": hid,
                        "tool": action.tool,
                        "exit_code": result.exit_code,
                        "error_kind": result.error_kind,
                        "outcome_class": eval_rep.outcome_class.value,
                        "ratchet_decision": eval_rep.ratchet_decision.value,
                        "info_gain_score": eval_rep.info_gain_score,
                        "lesson_learned": str(eval_rep.lesson_learned or "")[:300],
                    },
                )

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
                or (snap.state == ResourceState.YELLOW and self.step_num % 3 == 0)
                or snap.state in (ResourceState.ORANGE, ResourceState.RED)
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

            # 7b. PERIODIC & ANOMALY-DRIVEN LLM SELF-REFLECTION LOG AUDIT
            should_ref, ref_reason = self.reflector.should_reflect(
                mission_id=self.mission_id,
                step_num=self.step_num,
                interval_tries=self.config.mission.reflection_interval_tries,
            )
            if should_ref:
                ref_model = self.router.get_model_for_role("orchestrator") if self.router else "deterministic"
                await self._set_activity(
                    "REFLECTING",
                    f"Auditing recent logs, progress, and strategy ({ref_reason})...",
                    model=ref_model,
                )
                ref_report = await self.reflector.reflect(
                    mission_id=self.mission_id,
                    step_num=self.step_num,
                    target=self.target,
                    bounty_goal=self._bounty_goal_summary(),
                    operator_prompt=self.prompt,
                    trigger_reason=ref_reason,
                )
                if self.event_logger:
                    self.event_logger.info(
                        EventCategory.ORCHESTRATOR,
                        "SELF_REFLECTION",
                        f"Self-reflection ({ref_reason}): productive={ref_report.is_productive}, issues={len(ref_report.issues_detected)}, blocked={ref_report.tools_blocked}, added_hyps={ref_report.hypotheses_added}",
                        mission_id=self.mission_id,
                        component="reflector",
                        details={
                            "step_num": ref_report.step_num,
                            "trigger": ref_reason,
                            "used_llm": ref_report.used_llm,
                            "is_productive": ref_report.is_productive,
                            "issues_detected": ref_report.issues_detected,
                            "tools_blocked": ref_report.tools_blocked,
                            "hypotheses_dropped": ref_report.hypotheses_dropped,
                            "hypotheses_added": ref_report.hypotheses_added,
                            "operator_question": ref_report.operator_question,
                        },
                    )
                if not ref_report.is_productive or ref_report.issues_detected or ref_report.operator_question:
                    chat_md = ref_report.to_chat_markdown()
                    self.store.add_chat_message(self.mission_id, "agent", chat_md)
                    await self._emit_ui("chat", {"role": "agent", "content": chat_md})
                await self._emit_ui(
                    "self_reflection",
                    {
                        "step_num": ref_report.step_num,
                        "trigger": ref_reason,
                        "is_productive": ref_report.is_productive,
                        "assessment": ref_report.assessment,
                        "issues_detected": ref_report.issues_detected,
                        "tools_blocked": ref_report.tools_blocked,
                        "hypotheses_dropped": ref_report.hypotheses_dropped,
                        "hypotheses_added": ref_report.hypotheses_added,
                        "operator_question": ref_report.operator_question,
                    },
                )

            # 8. WATCHDOG
            if (self.config.mission.stop_on_bounty_earned or self.config.mission.stop_on_objective_proof) and self._bounty_earned(verified):
                termination_reason = "objective_met"
                self.store.add_chat_message(
                    self.mission_id,
                    "agent",
                    "Bounty earned! Qualifying verified finding(s) produced; moving to reporting.",
                )
                break
            if self.max_iterations is not None and self.iterations_counted >= self.max_iterations:
                termination_reason = "iteration_limit"
                self.store.add_chat_message(
                    self.mission_id,
                    "agent",
                    f"Operator-set iteration limit reached ({self.iterations_counted}/{self.max_iterations}); moving to reporting.",
                )
                break
            if self.global_zero_signal_streak >= self.config.mission.global_stagnation_tries:
                under_floor = self.max_iterations is None or self.iterations_counted < self.config.mission.min_iterations
                esc_cap = self.config.mission.max_stagnation_escalations
                if under_floor and self._stagnation_escalations >= esc_cap:
                    # Livelock guard: escalate->reset->stagnate cycles stopped making counted
                    # progress (e.g. degenerate tool/LLM output). Report instead of spinning.
                    await self._stagnation_limit_reached()
                    break
                if under_floor:
                    # Strategy escalation instead of stopping: when unlimited (until bounty earned)
                    # or below the floor, synthesize a better-informed wave and keep hunting.
                    requeued = await self._escalate_wave(
                        reason=f"global stagnation at {self.global_zero_signal_streak} zero-signal tries — escalating wave"
                    )
                    if not requeued:
                        cleared = self.store.clear_constraints_by_type(self.mission_id, "DEAD_VECTOR")
                        self._layer_discard_streak.clear()
                        self._layer_dup_streak.clear()
                        if cleared > 0:
                            requeued = await self._escalate_wave(
                                reason=f"reset {cleared} DEAD_VECTOR layer(s) after stagnation"
                            )
                    if requeued:
                        self.global_zero_signal_streak = 0
                        continue
                termination_reason = "stagnation"
                self.store.add_chat_message(
                    self.mission_id,
                    "agent",
                    "Global stagnation threshold reached; moving to reporting.",
                )
                break

        # Drain any detached Strix scan started during this mission before reporting
        await self._drain_detached_strix()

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
        termination_reason = self._stop_reason or termination_reason
        self.store.update_mission(self.mission_id, status=self.status.value)
        if self.profile_library is not None:
            await asyncio.to_thread(
                self.profile_library.commit_session_profile,
                self.target,
                reason=f"end of session {self.mission_id} ({self.status.value.lower()}, {len(tries_rows)} tries, {len(findings_rows)} findings)",
            )
        summary_msg = (
            f"Assessment {self.status.value}: {len(findings_rows)} verified finding(s) "
            f"across {len(tries_rows)} tries ({self.iterations_counted} counted iterations vs floor "
            f"{self.config.mission.min_iterations}). Report exported to {self.last_report_paths['markdown']}."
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
                details={
                    "findings": len(findings_rows),
                    "tries": len(tries_rows),
                    "status": self.status.value,
                    "termination_reason": termination_reason,
                    "iterations": self.iterations_counted,
                    "iteration_floor": self.config.mission.min_iterations,
                },
            )
        await self._emit_ui(
            "mission_complete",
            {
                "status": self.status.value,
                "termination_reason": termination_reason,
                "findings_count": len(findings_rows),
                "tries_count": len(tries_rows),
                "report_paths": {k: str(v) for k, v in self.last_report_paths.items()},
            },
        )
        return {
            "mission_id": self.mission_id,
            "status": self.status.value,
            "termination_reason": termination_reason,
            "iterations": self.iterations_counted,
            "iteration_floor": self.config.mission.min_iterations,
            "coverage": self.coverage.snapshot(self.mission_id),
            "findings": findings_rows,
            "tries": tries_rows,
            "lessons": lessons_rows,
            "report_paths": {k: str(v) for k, v in self.last_report_paths.items()},
            "assessment_plan": self.assessment_plan.to_dict() if self.assessment_plan is not None else None,
            "bounty_reports": [
                {k: v for k, v in r.items() if k != "markdown"}
                for r in self.bounty_reports_created
            ],
        }

    async def _run_strixctl_once(self, subcommand: str) -> Any:
        """Invoke strixctl directly (bypassing DuplicateGuard) for lifecycle drain/collect/stop."""
        adapter = self.adapters.get("strixctl")
        cmd, env = adapter.build_command(
            self.target,
            [subcommand],
            tools_root=self.config.paths.resolve_tools_root(),
        )
        t0 = time.monotonic()
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=30.0)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            return None
        elapsed = time.monotonic() - t0
        return adapter.parse_output(
            target=self.target,
            args=[subcommand],
            stdout=stdout_b.decode("utf-8", errors="replace"),
            stderr=stderr_b.decode("utf-8", errors="replace"),
            exit_code=int(proc.returncode or 0),
            duration_s=elapsed,
        )

    async def _drain_detached_strix(self) -> None:
        """Poll a detached Strix run briefly before REPORTING, collect verified PoCs, and clean up."""
        if not self._detached_strix_started or self._stop_requested:
            return
        try:
            drain_cap_s = max(0, int(os.environ.get("BH_STRIX_DRAIN_CAP_S", "300")))
        except ValueError:
            drain_cap_s = 300
        if self.max_hours and self.started_monotonic:
            remaining = max(0.0, self.max_hours * 3600.0 - (time.monotonic() - self.started_monotonic))
            drain_cap_s = min(drain_cap_s, int(remaining))

        deadline = time.monotonic() + drain_cap_s
        last_status = "running"
        try:
            while True:
                st_res = await self._run_strixctl_once("status")
                if st_res is None:
                    break
                last_status = str((st_res.signals or {}).get("strix_status") or "")
                if last_status != "running" or time.monotonic() >= deadline or self._stop_requested:
                    break
                await self._set_activity(
                    "EVALUATING",
                    f"Waiting for detached Strix scan to finish before reporting ({int(deadline - time.monotonic())}s cap left)...",
                    tool="strixctl",
                )
                await asyncio.sleep(min(15.0, max(1.0, deadline - time.monotonic())))

            col_res = await self._run_strixctl_once("collect")
            if col_res is not None:
                verified = self.verifier.verify_result(col_res)
                existing_keys = {
                    (str(f.get("title", "")).lower(), str(f.get("affected_asset", "")).lower())
                    for f in self.store.list_findings(self.mission_id)
                }
                for vf in verified:
                    key = (vf.title.lower(), vf.affected_asset.lower())
                    if key in existing_keys:
                        continue
                    existing_keys.add(key)
                    self.store.add_finding(
                        self.mission_id,
                        hypothesis_id=None,
                        try_id=None,
                        tier=vf.tier.value,
                        severity=vf.severity.value,
                        title=vf.title,
                        cve_cwe=vf.cve_cwe,
                        affected_asset=vf.affected_asset,
                        verifier_type=vf.verifier_type,
                        proof_summary=vf.proof_summary,
                        evidence_paths=list(vf.evidence_paths),
                        root_cause=vf.root_cause,
                        recommended_action=vf.recommended_action,
                    )
                    msg = f"Verified {vf.tier.value} [{vf.severity.value}] {vf.title} on {vf.affected_asset} ({vf.verifier_type})"
                    self.store.add_chat_message(self.mission_id, "agent", msg, {"finding": vf.model_dump()})
                    await self._emit_ui("finding_verified", vf.model_dump())

            if last_status == "running":
                await self._run_strixctl_once("stop")
        except Exception:
            pass
        finally:
            self._detached_strix_started = False
