"""FastAPI localhost server (127.0.0.1 only) with WebSocket/SSE, Event Log, Startup Diagnostics, and AI Onboarding."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import Request, FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from harness.config import HarnessConfig, REPO_ROOT, load_config
from harness.core.autoresearch import ResultsLedger
from harness.core.bounty_docs import BountyProgramLibrary
from harness.core.bounty_reports import BountyReportLibrary
from harness.core.chat_agent import OperatorChatAgent
from harness.core.dossier import TargetDossierStore
from harness.core.event_log import configure_console_logging, EventCategory, EventLogger
from harness.core.markdown_brain import MarkdownBrain, build_live_tool_catalog
from harness.core.memory import PlaybookMemoryStore
from harness.core.onboarding import OnboardingOrchestrator
from harness.core.orchestrator import MissionOrchestrator
from harness.core.profile_library import ProfileLibrary
from harness.core.profiler import TargetProfiler
from harness.core.resource_guard import ResourceGuard
from harness.core.session_history import REMOVAL_PREFIX, SessionHistory
from harness.models import OFFENSIVE_MODE_POLICY, OffensiveMode
from harness.core.runner import ToolExecutorFn
from harness.core.startup_diagnostics import (
    StartupDiagnosticReport,
    StartupDiagnosticsAnalyzer,
    apply_config_proposal,
)
from harness.llm.router import LlamaSwapRouter, VALID_ROLES
from harness.models import Allowlist, ApprovalStatus, AutonomyMode
from harness.server.http_tools import local_mutation, local_request
from harness.tools.browser_crawler import AssistedSessionBroker


STATIC_DIR = Path(__file__).resolve().parent / "static"


class AttachmentPayload(BaseModel):
    filename: str
    content: str
    content_type: str = "text/plain"


class StartMissionRequest(BaseModel):
    prompt: str
    target: str
    autonomy_mode: AutonomyMode = AutonomyMode.AUTONOMOUS
    max_hours: float | None = None
    max_iterations: int | None = None
    owner_type: str = "own_environment"
    written_authorization_ref: str = ""
    offensive_mode: str = "aggressive"  # kept for legacy API compat; operator prompt/bounty brief govern rules
    cidrs: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    ssids: list[str] = Field(default_factory=list)
    local_paths: list[str] = Field(default_factory=list)
    excluded_hosts: list[str] = Field(default_factory=list)
    max_steps: int | None = None
    max_rps: float | None = None
    attachments: list[AttachmentPayload] = Field(default_factory=list)
    additional_context: str = ""
    bounty_id: str = ""
    # Per-mission compliance override (program-mandated headers such as a required User-Agent) and
    # egress program-key; when omitted, the egress key defaults to bounty_id and headers to config.
    http_required_headers: dict[str, str] | None = None
    http_program_key: str | None = None


class RetestProfileRequest(BaseModel):
    additional_info: str = ""
    autonomy_mode: AutonomyMode = AutonomyMode.AUTONOMOUS
    offensive_mode: str | None = None
    max_hours: float | None = None
    max_iterations: int | None = None
    max_steps: int | None = None
    extra_allowlist: list[str] = Field(default_factory=list)
    attachments: list[AttachmentPayload] = Field(default_factory=list)


class SteerRequest(BaseModel):
    message: str


class ModeRequest(BaseModel):
    autonomy_mode: AutonomyMode


class ContextWindowRequest(BaseModel):
    context_window_tokens: int = Field(..., ge=4096, le=524288)


class ApprovalResolutionRequest(BaseModel):
    decision: ApprovalStatus
    edited_args: list[str] | None = None
    operator_note: str = ""


class CreateBountyDocumentRequest(BaseModel):
    url: str
    pasted_text: str = ""
    attachments: list[AttachmentPayload] = Field(default_factory=list)


class UpdateBountyDocumentRequest(BaseModel):
    instructions: str
    attachments: list[AttachmentPayload] = Field(default_factory=list)


class AddBountyAccountRequest(BaseModel):
    email: str = ""
    username: str = ""
    password: str = ""
    token: str = ""
    role: str = "standard"
    login_url: str = ""
    target_asset: str = ""
    notes: str = ""


class ChatMessageRequest(BaseModel):
    message: str
    autonomy_mode: AutonomyMode = AutonomyMode.AUTONOMOUS
    mission_id: str | None = None
    extra_allowlist: list[str] = Field(default_factory=list)
    offensive_mode: str | None = None  # legacy optional field; operator prompt/bounty brief govern rules
    attachments: list[AttachmentPayload] = Field(default_factory=list)
    max_hours: float | None = None
    max_iterations: int | None = None


def _parse_explicit_limits(text: str) -> tuple[float | None, int | None]:
    """Extract explicit operator time/iteration limits from natural-language prompt text."""
    import re

    t = (text or "").lower()
    hours: float | None = None
    iters: int | None = None

    m_h = re.search(r"\b(?:max|limit|for|timeout|time\s*limit)\s*(?:of\s*)?(\d+(?:\.\d+)?)\s*(?:hours?|hrs?|h)\b", t)
    if m_h:
        val = float(m_h.group(1))
        if val > 0:
            hours = val
    else:
        m_m = re.search(r"\b(?:max|limit|for|timeout|time\s*limit)\s*(?:of\s*)?(\d+(?:\.\d+)?)\s*(?:minutes?|mins?|m)\b", t)
        if m_m:
            val = float(m_m.group(1))
            if val > 0:
                hours = round(val / 60.0, 4)

    m_i = re.search(r"\b(?:max|limit|cap|stop\s+after)\s*(?:of\s*)?(\d+)\s*(?:iterations?|iters?|tries|steps)\b", t)
    if m_i:
        val_i = int(m_i.group(1))
        if val_i > 0:
            iters = val_i
    return hours, iters


class ModelAssignRequest(BaseModel):
    role: str
    model_id: str


class ApplyConfigProposalRequest(BaseModel):
    proposal_id: str | None = None
    config_path: str
    proposed_value: Any


class OnboardingPlanRequest(BaseModel):
    llm_base_url: str = "http://127.0.0.1:8080/v1"
    primary_model: str
    utility_model: str | None = None


class OnboardingStepRequest(BaseModel):
    step_id: str
    dry_run: bool = False
    skip: bool = False


class AssistedLoginStartRequest(BaseModel):
    target_url: str
    account_label: str = "account_a"
    mission_id: str | None = None
    headless: bool = False


class AssistedLoginCaptureRequest(BaseModel):
    account_label: str = "account_a"
    mission_id: str | None = None
    session_id: str | None = None


class AssistedLoginCancelRequest(BaseModel):
    account_label: str = "account_a"
    mission_id: str | None = None
    session_id: str | None = None


class EventHub:
    """Broadcasts live JSON events to WebSocket and SSE subscribers."""

    def __init__(self) -> None:
        self._ws_clients: set[WebSocket] = set()
        self._sse_queues: set[asyncio.Queue[dict[str, Any]]] = set()

    async def register_ws(self, ws: WebSocket) -> None:
        await ws.accept()
        self._ws_clients.add(ws)

    def unregister_ws(self, ws: WebSocket) -> None:
        self._ws_clients.discard(ws)

    def register_sse(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=256)
        self._sse_queues.add(q)
        return q

    def unregister_sse(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._sse_queues.discard(q)

    async def broadcast(self, event_type: str, payload: dict[str, Any]) -> None:
        msg = {"type": event_type, "payload": payload}
        dead: list[WebSocket] = []
        for ws in list(self._ws_clients):
            try:
                await ws.send_json(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._ws_clients.discard(ws)

        for q in list(self._sse_queues):
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                pass


class HarnessRuntime:
    """Holds live server state, event logger, startup diagnostics, onboarding, and active missions."""

    def __init__(
        self,
        config: HarnessConfig,
        *,
        config_file: Path | None = None,
        runtime_dir: Path | None = None,
        router: LlamaSwapRouter | None = None,
        custom_executor: ToolExecutorFn | None = None,
    ) -> None:
        self.config = config
        self.config_file = config_file or (REPO_ROOT / "config.yaml")
        self.runtime_dir = runtime_dir or self._pick_writable_runtime_dir(config.paths.resolve_tools_root())
        self.missions_dir = self.runtime_dir / "missions"
        self.missions_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir = self.runtime_dir / "logs"
        self.logs_dir.mkdir(parents=True, exist_ok=True)

        self.hub = EventHub()
        self.event_logger = EventLogger(
            self.logs_dir / "events.jsonl",
            min_level=config.logging.level,
            console=config.logging.console,
            detail_max_chars=config.logging.debug_detail_max_chars,
        )
        self.session_history = SessionHistory(self.missions_dir, self.event_logger)
        if config.logging.console:
            configure_console_logging(config.logging.level)
        self.router = router or LlamaSwapRouter(config.llm, event_logger=self.event_logger)
        self.playbook_store = PlaybookMemoryStore(self.runtime_dir / "playbook_memory.db")
        self.resource_guard = ResourceGuard(
            config.resource_guard,
            on_single_model_mode=self.router.set_single_model_mode,
            event_logger=self.event_logger,
        )
        self.onboarding = OnboardingOrchestrator(
            config_file=self.config_file,
            state_file=self.runtime_dir / "setup_state.json",
            tools_root=self.runtime_dir,
            event_logger=self.event_logger,
        )
        self.dossier = TargetDossierStore(self.logs_dir / "target_dossier.json")
        if runtime_dir is not None:
            # Isolated test/custom runtime: store profiles inside runtime_dir without remote git push
            self.profile_library = ProfileLibrary(
                self.runtime_dir / "profiles",
                auto_sync=False,
                event_logger=self.event_logger,
            )
        else:
            self.profile_library = ProfileLibrary(
                self.runtime_dir / "profiles",
                repo_dir=self.config.paths.resolve_profiles_repo_dir(),
                repo_url=self.config.paths.profiles_repo_url,
                auto_sync=self.config.paths.profiles_auto_sync,
                event_logger=self.event_logger,
            )
        self.bounty_library = BountyProgramLibrary(
            self.runtime_dir / "bounties",
            profile_library=self.profile_library,
            router=self.router,
        )
        self.bounty_report_library = BountyReportLibrary(
            self.runtime_dir / "reports",
            profile_library=self.profile_library,
            router=self.router,
        )
        self.chat_agent = OperatorChatAgent(
            config=self.config,
            router=self.router,
            resource_guard=self.resource_guard,
            tools_root=self.runtime_dir,
            event_logger=self.event_logger,
            on_ui_event=self.hub.broadcast,
            custom_executor=custom_executor,
            dossier=self.dossier,
            profile_library=self.profile_library,
            bounty_library=self.bounty_library,
            max_iterations=self.config.mission.chat_max_iterations,
        )
        self.custom_executor = custom_executor
        self.missions: dict[str, MissionOrchestrator] = {}
        self.mission_tasks: dict[str, asyncio.Task[Any]] = {}
        self.session_broker = AssistedSessionBroker(self.runtime_dir)
        self.startup_report: StartupDiagnosticReport | None = None

        # Forward structured EventLogger records live to WebSocket/SSE clients
        def _forward_event(record: dict[str, Any]) -> None:
            try:
                loop = asyncio.get_running_loop()
                loop.create_task(self.hub.broadcast("event_log", record))
            except RuntimeError:
                pass

        self.event_logger.subscribe(_forward_event)

    @staticmethod
    def _pick_writable_runtime_dir(preferred: Path) -> Path:
        try:
            preferred.mkdir(parents=True, exist_ok=True)
            probe = preferred / ".write_probe"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink(missing_ok=True)
            return preferred
        except OSError:
            fallback = REPO_ROOT / ".runtime"
            fallback.mkdir(parents=True, exist_ok=True)
            return fallback

    async def startup(self) -> None:
        # 1. Inspect previous run for critical errors (LLM timeouts, RAM OOM, crashes) BEFORE marking new run
        analyzer = StartupDiagnosticsAnalyzer(self.event_logger, self.config)
        self.startup_report = analyzer.analyze_previous_run()

        # 2. Mark new run started
        self.event_logger.mark_run_started(
            {
                "server": self.config.server.model_dump(),
                "llm_roles": self.router.role_assignments,
                "resource_guard": self.config.resource_guard.model_dump(),
            }
        )

        # 3. Discover live llama-swap models (non-fatal if llama-swap is temporarily stopped)
        try:
            await self.router.discover_models()
        except Exception:
            pass

        # 4. Start background host RAM watchdog
        await self.resource_guard.start_background_loop()

    async def shutdown(self) -> None:
        await self.resource_guard.stop_background_loop()
        self.session_broker.shutdown_all()
        for orch in self.missions.values():
            orch.runner.close_http_tools()
            orch.stop(reason="server_shutdown")
        for task in self.mission_tasks.values():
            task.cancel()
        self.event_logger.mark_run_stopped("clean_shutdown")


def create_app(
    config: HarnessConfig | None = None,
    *,
    config_file: Path | None = None,
    runtime_dir: Path | None = None,
    router: LlamaSwapRouter | None = None,
    custom_executor: ToolExecutorFn | None = None,
) -> FastAPI:
    cfg = config or load_config(config_file)
    rt = HarnessRuntime(
        cfg,
        config_file=config_file,
        runtime_dir=runtime_dir,
        router=router,
        custom_executor=custom_executor,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await rt.startup()
        try:
            yield
        finally:
            await rt.shutdown()

    app = FastAPI(title="RedLoom — Local Security Assessment Harness", lifespan=lifespan)
    app.state.runtime = rt
    history_lock = asyncio.Lock()

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    async def index():
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/api/health")
    async def health():
        mem = rt.resource_guard.sample_memory()
        return {
            "status": "ok",
            "run_id": rt.event_logger.run_id,
            "server_host": rt.config.server.host,
            "memory": mem.to_dict(),
            "single_model_mode": rt.router.single_model_mode,
            "models_count": len(rt.router.get_cached_models()),
            "is_first_run": rt.onboarding.is_first_run(),
            "startup_needs_attention": bool(rt.startup_report and rt.startup_report.needs_attention),
            "active_missions": sum(1 for o in rt.missions.values() if o.status.value not in ("COMPLETE", "STOPPED", "FAILED")),
            "retained_missions": len(rt.missions),
        }

    # --- Local LLM Models ---
    @app.get("/api/models")
    async def get_models(refresh: bool = False):
        if refresh or not rt.router.get_cached_models():
            try:
                await rt.router.discover_models()
            except Exception:
                pass
        return {
            "base_url": rt.router.config.base_url,
            "models": rt.router.get_cached_models(),
            "roles": rt.router.role_assignments,
            "valid_roles": list(VALID_ROLES),
            "single_model_mode": rt.router.single_model_mode,
            "parallel_capacity": rt.router.get_parallel_capacity(),
            "context_window_tokens": rt.config.llm.context_window_tokens,
            "refusal_events": rt.router.refusal_events[-10:],
        }

    @app.get("/api/skills")
    async def list_chat_skills():
        """Auto-discover all harness skills from skills/*/SKILL.md for chat `/` autocomplete."""
        brain = MarkdownBrain(program_md_path=rt.config.paths.resolve_program_md())
        raw_skills = brain.list_skills()
        items: list[dict[str, str]] = []
        for sk in raw_skills:
            slug = str(sk.get("dir") or sk.get("name") or "").strip().lstrip("/")
            if not slug:
                continue
            items.append(
                {
                    "command": f"/{slug}",
                    "name": str(sk.get("name") or slug),
                    "description": str(sk.get("description") or "").strip(),
                }
            )
        return {"skills": items, "count": len(items)}

    @app.post("/api/models/assign")
    async def assign_model(req: ModelAssignRequest):
        try:
            rt.router.set_role_model(req.role, req.model_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        rt.event_logger.info(
            EventCategory.CONFIG,
            "LLM_ROLE_ASSIGNED",
            f"Assigned model '{req.model_id}' to role '{req.role}'",
            component="server",
            details={"role": req.role, "model_id": req.model_id},
        )
        await rt.hub.broadcast("models_updated", {"roles": rt.router.role_assignments})
        return {"roles": rt.router.role_assignments}

    @app.post("/api/models/context")
    async def update_context_window(req: ContextWindowRequest):
        rt.config.llm.context_window_tokens = int(req.context_window_tokens)
        for orch in rt.missions.values():
            if hasattr(orch, "memory") and orch.memory is not None:
                orch.memory.context_window_tokens = int(req.context_window_tokens)
        rt.event_logger.info(
            EventCategory.CONFIG,
            "LLM_CONTEXT_WINDOW_UPDATED",
            f"Updated context window to {req.context_window_tokens} tokens",
            component="server",
            details={"context_window_tokens": req.context_window_tokens},
        )
        await rt.hub.broadcast(
            "context_updated",
            {"context_window_tokens": rt.config.llm.context_window_tokens},
        )
        return {"context_window_tokens": rt.config.llm.context_window_tokens}

    # --- Event Log & Startup Diagnostics ---
    @app.get("/api/events")
    async def list_events(
        min_severity: str | None = Query(default=None),
        category: str | None = Query(default=None),
        run_id: str | None = Query(default=None),
        mission_id: str | None = Query(default=None),
        limit: int = Query(default=150, ge=1, le=1000),
    ):
        events = rt.event_logger.read_events(
            run_id=run_id,
            mission_id=mission_id,
            min_severity=min_severity,
            category=category,
            limit=limit,
        )
        return {
            "current_run_id": rt.event_logger.run_id,
            "runs": rt.event_logger.list_runs(),
            "events": events,
        }

    @app.get("/api/diagnostics/startup")
    async def get_startup_diagnostics():
        if rt.startup_report is None:
            rt.startup_report = StartupDiagnosticsAnalyzer(rt.event_logger, rt.config).analyze_previous_run()
        return rt.startup_report.to_dict()

    @app.post("/api/diagnostics/apply")
    async def apply_diagnostic_proposal(req: ApplyConfigProposalRequest):
        try:
            backup_path, _ = apply_config_proposal(
                rt.config_file,
                req.config_path,
                req.proposed_value,
                event_logger=rt.event_logger,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        rt.config = load_config(rt.config_file)
        if rt.startup_report is not None:
            for p in rt.startup_report.proposals:
                if p.config_path == req.config_path or (req.proposal_id and p.proposal_id == req.proposal_id):
                    p.applied = True
        return {
            "applied": True,
            "config_path": req.config_path,
            "new_value": req.proposed_value,
            "backup_path": str(backup_path),
        }

    # --- First-Run AI-Orchestrated Onboarding ---
    @app.get("/api/onboarding/status")
    async def onboarding_status():
        diag = rt.onboarding.doctor.diagnose(extra_llm_endpoints=[rt.router.config.base_url])
        return {
            "is_first_run": rt.onboarding.is_first_run(),
            "state": rt.onboarding.load_setup_state(),
            "diagnosis": diag.to_dict(),
            "current_plan": rt.onboarding.current_plan.to_dict() if rt.onboarding.current_plan else None,
        }

    @app.post("/api/onboarding/plan")
    async def onboarding_plan(req: OnboardingPlanRequest):
        plan = await rt.onboarding.build_setup_plan(
            llm_base_url=req.llm_base_url,
            primary_model=req.primary_model,
            utility_model=req.utility_model,
            router=rt.router if req.llm_base_url.rstrip("/") == rt.router.config.base_url else None,
        )
        return plan.to_dict()

    @app.post("/api/onboarding/step")
    async def onboarding_step(req: OnboardingStepRequest):
        plan = rt.onboarding.current_plan
        if plan is None:
            raise HTTPException(status_code=400, detail="Generate an onboarding setup plan first via POST /api/onboarding/plan")
        if req.skip:
            step = next((s for s in plan.steps if s.id == req.step_id), None)
            if step is None:
                raise HTTPException(status_code=404, detail=f"Step '{req.step_id}' not found")
            step.status = "SKIPPED"
            return step.to_dict()
        try:
            step = await rt.onboarding.execute_step(plan, req.step_id, router=rt.router, dry_run=req.dry_run)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return step.to_dict()

    @app.post("/api/onboarding/complete")
    async def onboarding_complete():
        plan = rt.onboarding.current_plan
        diag = rt.onboarding.doctor.diagnose(extra_llm_endpoints=[rt.router.config.base_url])
        base_url = plan.llm_base_url if plan else rt.router.config.base_url
        primary = plan.primary_model if plan else rt.router.get_model_for_role("orchestrator")
        util = plan.utility_model if plan else rt.router.get_model_for_role("utility_compactor")
        rt.onboarding.mark_setup_complete(diag, base_url, primary, util)
        return {"setup_completed": True, "state": rt.onboarding.load_setup_state()}

    def _build_mission_chat_context(orch: MissionOrchestrator) -> dict[str, Any]:
        findings = orch.store.list_findings(orch.mission_id)
        tries = orch.store.list_tries(orch.mission_id)
        keep_count = sum(1 for t in tries if str(t.get("outcome_class") or "") in ("PROOF_A", "PROOF_B", "SIGNAL_GAIN"))
        tool_counts: dict[str, int] = {}
        for t in tries:
            tn = str(t.get("tool_name") or "").strip()
            if tn:
                tool_counts[tn] = tool_counts.get(tn, 0) + 1
        tier_a = [f for f in findings if str(f.get("tier") or "").upper() == "TIER_A"]
        tier_b = [f for f in findings if str(f.get("tier") or "").upper() == "TIER_B"]
        bounty_reports = list(getattr(orch, "bounty_reports_created", []) or [])
        profile_summary: dict[str, Any] = {}
        tp = getattr(orch, "target_profile", None)
        if tp is not None:
            profile_summary = {
                "technologies": list(getattr(tp, "technologies", []) or [])[:25],
                "packages": list(getattr(tp, "packages", []) or [])[:30],
                "known_cves": list(getattr(tp, "known_cves", []) or [])[:25],
                "open_ports": list(getattr(tp, "open_ports", []) or [])[:20],
            }
        return {
            "mission_id": orch.mission_id,
            "target": orch.target,
            "status": orch.status.value,
            "autonomy_mode": orch.gate.mode.value,
            "step_num": orch.step_num,
            "bounty_id": getattr(orch, "bounty_id", ""),
            "findings_count": len(findings),
            "tier_a_count": len(tier_a),
            "tier_b_count": len(tier_b),
            "findings": [
                {
                    "tier": f.get("tier", ""),
                    "severity": f.get("severity", ""),
                    "title": f.get("title", ""),
                    "cve_cwe": f.get("cve_cwe", ""),
                    "affected_asset": f.get("affected_asset", ""),
                    "verifier_type": f.get("verifier_type", ""),
                    "proof_summary": str(f.get("proof_summary") or "")[:300],
                }
                for f in findings[:25]
            ],
            "bounty_reports_created": bounty_reports,
            "bounty_reward_qualified": bool(bounty_reports or tier_a),
            "tries_count": len(tries),
            "keep_count": keep_count,
            "discard_count": max(0, len(tries) - keep_count),
            "tools_used": tool_counts,
            "iterations": orch.iterations_counted,
            "iteration_floor": rt.config.mission.min_iterations,
            "iteration_ceiling": orch.max_iterations,
            **orch._limits_payload(),
            "wave": orch.current_wave,
            "coverage": orch.coverage.snapshot(orch.mission_id),
            "target_profile": profile_summary,
            "report_md_path": str((orch.last_report_paths or {}).get("markdown") or (orch.mission_dir / "reports" / "report.md")),
        }

    def _load_latest_disk_mission_context() -> dict[str, Any] | None:
        if not rt.missions_dir.exists():
            return None
        dirs = sorted(
            (
                d for d in rt.missions_dir.iterdir()
                if not d.name.startswith(REMOVAL_PREFIX) and d.is_dir() and (d / "mission.db").exists()
            ),
            key=lambda d: d.stat().st_mtime,
            reverse=True,
        )
        if not dirs:
            return None
        latest_dir = dirs[0]
        try:
            store = MissionStore(latest_dir)
            mid = latest_dir.name
            m = store.get_mission(mid)
            if not m:
                return None
            findings = store.list_findings(mid)
            tries = store.list_tries(mid)
            tool_counts: dict[str, int] = {}
            for t in tries:
                tn = str(t.get("tool_name") or "").strip()
                if tn:
                    tool_counts[tn] = tool_counts.get(tn, 0) + 1
            tier_a = [f for f in findings if str(f.get("tier") or "").upper() == "TIER_A"]
            tier_b = [f for f in findings if str(f.get("tier") or "").upper() == "TIER_B"]
            return {
                "mission_id": mid,
                "target": str(m.get("target") or ""),
                "status": str(m.get("status") or "COMPLETE"),
                "autonomy_mode": str(m.get("autonomy_mode") or "autonomous"),
                "step_num": len(tries),
                "bounty_id": "",
                "findings_count": len(findings),
                "tier_a_count": len(tier_a),
                "tier_b_count": len(tier_b),
                "findings": [
                    {
                        "tier": f.get("tier", ""),
                        "severity": f.get("severity", ""),
                        "title": f.get("title", ""),
                        "cve_cwe": f.get("cve_cwe", ""),
                        "affected_asset": f.get("affected_asset", ""),
                        "verifier_type": f.get("verifier_type", ""),
                        "proof_summary": str(f.get("proof_summary") or "")[:300],
                    }
                    for f in findings[:25]
                ],
                "bounty_reports_created": [],
                "bounty_reward_qualified": bool(tier_a),
                "tries_count": len(tries),
                "tools_used": tool_counts,
                "report_md_path": str(latest_dir / "reports" / "report.md"),
            }
        except Exception:
            return None

    # --- Conversational Flexible Operator Chat ---
    @app.post("/api/chat")
    async def operator_chat(req: ChatMessageRequest):
        active_info: dict[str, Any] | None = None
        active_orch: MissionOrchestrator | None = None
        if req.mission_id and req.mission_id in rt.missions:
            active_orch = rt.missions[req.mission_id]
        else:
            # Prefer an actively running mission; otherwise attach the most recent completed mission
            # so post-mission Q&A ("what are the 7 findings?", "did you earn the bounty?") has full context.
            running = [
                o for o in rt.missions.values()
                if o.status.value not in ("COMPLETE", "STOPPED", "FAILED")
            ]
            if running:
                active_orch = running[-1]
            elif rt.missions:
                active_orch = list(rt.missions.values())[-1]
        if active_orch is not None:
            active_info = _build_mission_chat_context(active_orch)
        else:
            active_info = _load_latest_disk_mission_context()

        raw_attachments = [a.model_dump() for a in req.attachments[:5]]
        try:
            turn = await rt.chat_agent.handle_message(
                req.message,
                active_mission=active_info,
                autonomy_mode=req.autonomy_mode,
                extra_allowlist=req.extra_allowlist,
                offensive_mode=(req.offensive_mode or rt.config.offensive.default_mode),
                attachments=raw_attachments,
            )
            started_mission_id: str | None = None

            if turn.should_start_mission and turn.detected_target:
                # Start a mission automatically from the target detected in chat!
                extra_cidrs = [x.strip() for x in req.extra_allowlist if "/" in x and not x.strip().startswith(("http://", "https://"))]
                extra_hosts = [x.strip() for x in req.extra_allowlist if x.strip() and "/" not in x]
                mission_attachments = list(req.attachments[:5])
                bounty_att = (turn.metadata or {}).get("bounty_attachment")
                if isinstance(bounty_att, dict) and bounty_att.get("content"):
                    mission_attachments.append(AttachmentPayload(**bounty_att))
                eff_offensive = (
                    req.offensive_mode
                    or str((turn.metadata or {}).get("recommended_offensive_mode") or "")
                    or rt.config.offensive.default_mode
                )
                orig_prompt = str((turn.metadata or {}).get("original_prompt") or "").strip()
                clarify_ans = str((turn.metadata or {}).get("clarification_answers") or "").strip()
                base_operator_text = orig_prompt or req.message
                if clarify_ans and clarify_ans != base_operator_text:
                    base_operator_text = f"{base_operator_text}\n\nOperator clarifications: {clarify_ans}"
                mission_prompt = (
                    base_operator_text
                    if not bounty_att
                    else f"/pen-test-app {turn.detected_target}\n\nOperator request: {base_operator_text}"
                )
                parsed_hours, parsed_iters = _parse_explicit_limits(base_operator_text)
                eff_max_hours = req.max_hours if req.max_hours is not None else parsed_hours
                eff_max_iters = req.max_iterations if req.max_iterations is not None else parsed_iters
                start_req = StartMissionRequest(
                    prompt=mission_prompt,
                    target=turn.detected_target,
                    autonomy_mode=req.autonomy_mode,
                    max_hours=eff_max_hours,
                    max_iterations=eff_max_iters,
                    offensive_mode=eff_offensive,
                    written_authorization_ref="operator-chat-turn",
                    cidrs=list(dict.fromkeys(turn.detected_cidrs + extra_cidrs)),
                    hosts=list(dict.fromkeys(turn.detected_hosts + extra_hosts)),
                    urls=turn.detected_urls,
                    attachments=mission_attachments[:5],
                    additional_context=clarify_ans,
                    bounty_id=str((turn.metadata or {}).get("bounty_id") or ""),
                )
                started = await create_and_start_mission(start_req)
                started_mission_id = started["mission_id"]
            elif turn.should_steer_mission and active_orch is not None:
                steer_text = req.message
                if raw_attachments:
                    att_summary = "\n\n".join(
                        f"[Attached File: {a['filename']}]\n{a['content'][:4000]}"
                        for a in raw_attachments
                        if a.get("content")
                    )
                    if att_summary:
                        steer_text = f"{req.message}\n\n{att_summary}".strip()
                steer_outcome = active_orch.steer(steer_text)
                if isinstance(steer_outcome, dict) and steer_outcome.get("summary"):
                    turn.reply = steer_outcome["summary"]
                await rt.hub.broadcast("chat", {"mission_id": active_orch.mission_id, "role": "operator", "content": steer_text})
                await rt.hub.broadcast(
                    "activity_update",
                    {
                        **active_orch.get_activity_snapshot(),
                        "detail": f"Applied operator steering: {req.message[:140]}",
                    },
                )

            if turn.detected_target:
                await rt.hub.broadcast("target_detected", {"target": turn.detected_target, "mission_id": started_mission_id or req.mission_id})

            return {
                "reply": turn.reply,
                "intent": turn.intent,
                "detected_target": turn.detected_target,
                "mission_id": started_mission_id or req.mission_id,
                "started_mission": bool(started_mission_id),
                "tool_runs": turn.tool_runs,
                "findings": turn.findings,
            }
        except HTTPException:
            raise
        except Exception as exc:
            rt.event_logger.error(
                EventCategory.ORCHESTRATOR,
                "CHAT_ENDPOINT_ERROR",
                f"Unhandled error in /api/chat: {exc}",
                component="server",
                details={"message_preview": req.message[:200], "error_type": type(exc).__name__},
            )
            raise HTTPException(status_code=500, detail=f"Chat handler error ({type(exc).__name__}): {exc}")

    @app.post("/api/chat/stop")
    async def stop_chat_agent():
        rt.chat_agent.stop()
        return {"status": "STOPPING"}

    # --- Incremental Target Findings & Dossier ---
    @app.get("/api/findings")
    async def get_findings_dossier():
        return rt.dossier.build_snapshot(rt.missions)

    @app.get("/api/findings/export")
    async def export_findings_markdown():
        md = rt.dossier.export_markdown(rt.missions)
        return PlainTextResponse(md, media_type="text/markdown; charset=utf-8")

    @app.post("/api/findings/clear")
    async def clear_findings_dossier():
        rt.dossier.clear()
        snap = rt.dossier.build_snapshot(rt.missions)
        await rt.hub.broadcast("dossier_updated", snap)
        return snap

    # --- Permanent Profiled Applications Library (Private GitHub Repo Backed) ---
    @app.get("/api/profiles")
    async def list_profiled_applications():
        return {
            "profiles": rt.profile_library.list_profiles(),
            "repo": rt.profile_library.get_repo_status(),
        }

    @app.post("/api/profiles/sync")
    async def sync_profiles_repo():
        pull_res = await asyncio.to_thread(rt.profile_library.pull_from_remote)
        push_res = await asyncio.to_thread(rt.profile_library.sync_to_remote, "", "manual sync", force=True)
        return {
            "pull": pull_res,
            "push": push_res,
            "repo": rt.profile_library.get_repo_status(),
            "profiles": rt.profile_library.list_profiles(),
            "bounties": rt.bounty_library.list_bounties(),
            "reports": rt.bounty_report_library.list_reports(),
        }

    # --- Submission-Ready Qualifying Bounty Finding Reports ---
    @app.get("/api/reports")
    async def list_bounty_reports():
        return {
            "reports": rt.bounty_report_library.list_reports(),
            "repo": rt.profile_library.get_repo_status(),
        }

    @app.get("/api/reports/{identifier}")
    async def get_bounty_report(identifier: str):
        rpt = rt.bounty_report_library.get_report(identifier)
        if rpt is None:
            raise HTTPException(status_code=404, detail=f"Bounty report '{identifier}' not found")
        return {"report": rpt, "repo": rt.profile_library.get_repo_status()}

    @app.get("/api/reports/{identifier}/raw")
    async def get_bounty_report_raw(identifier: str):
        rpt = rt.bounty_report_library.get_report(identifier)
        if rpt is None:
            raise HTTPException(status_code=404, detail=f"Bounty report '{identifier}' not found")
        return PlainTextResponse(str(rpt.get("markdown", "")), media_type="text/markdown; charset=utf-8")

    # --- Living Markdown Brain & Live Tool/Sub-Harness Catalog ---
    @app.get("/api/brain")
    async def get_markdown_brain():
        brain = MarkdownBrain(program_md_path=rt.config.paths.resolve_program_md())
        catalog = build_live_tool_catalog(rt.chat_agent.adapters, check_availability=rt.custom_executor is None)
        ready = [e.to_dict() for e in catalog if e.ready]
        missing = [e.to_dict() for e in catalog if not e.ready]
        return {
            "brain": brain.inventory(),
            "tool_catalog": {
                "ready_count": len(ready),
                "missing_count": len(missing),
                "ready": ready,
                "missing": missing,
            },
        }

    # --- Bug Bounty Program Documents (/create-bounty-document) ---
    @app.get("/api/bounties")
    async def list_bounty_documents():
        return {
            "bounties": rt.bounty_library.list_bounties(),
            "repo": rt.profile_library.get_repo_status(),
        }

    @app.post("/api/bounties/create")
    async def create_bounty_document(req: CreateBountyDocumentRequest):
        res = await rt.bounty_library.create_from_url(
            req.url,
            pasted_text=req.pasted_text,
            attachments=[a.model_dump() for a in req.attachments[:5]],
        )
        if not res.get("ok"):
            status = 422 if res.get("blocked_by_antibot") else 400
            raise HTTPException(status_code=status, detail=res.get("error") or "Failed to create bounty document")
        b = res["bounty"]
        await rt.hub.broadcast(
            "bounty_document_created",
            {
                "slug": b["slug"],
                "program_name": b["program_name"],
                "source_url": b["source_url"],
                "last_updated": b["last_updated"],
            },
        )
        return res

    @app.post("/api/bounties/{identifier}/update")
    async def update_bounty_document(identifier: str, req: UpdateBountyDocumentRequest):
        res = await rt.bounty_library.update_bounty(
            identifier,
            req.instructions,
            attachments=[a.model_dump() for a in req.attachments[:5]],
            sync_remote=True,
        )
        if not res.get("ok"):
            err = str(res.get("error") or "Failed to update bounty document")
            raise HTTPException(status_code=404 if "not found" in err.lower() else 400, detail=err)
        b = res["bounty"]
        await rt.hub.broadcast(
            "bounty_document_created",
            {
                "bounty_id": b.get("bounty_id", ""),
                "slug": b["slug"],
                "program_name": b["program_name"],
                "last_updated": b["last_updated"],
                "updated": True,
            },
        )
        return res

    @app.get("/api/bounties/{slug}")
    async def get_bounty_document(slug: str):
        b = rt.bounty_library.get_bounty(slug)
        if b is None:
            raise HTTPException(status_code=404, detail=f"Bounty document '{slug}' not found")
        return {"bounty": b, "repo": rt.profile_library.get_repo_status()}

    @app.get("/api/bounties/{slug}/raw")
    async def get_bounty_document_raw(slug: str):
        b = rt.bounty_library.get_bounty(slug)
        if b is None:
            raise HTTPException(status_code=404, detail=f"Bounty document '{slug}' not found")
        return PlainTextResponse(str(b.get("markdown", "")), media_type="text/markdown; charset=utf-8")

    @app.post("/api/bounties/{identifier}/accounts")
    async def add_bounty_account(identifier: str, req: AddBountyAccountRequest):
        res = await asyncio.to_thread(
            rt.bounty_library.add_account,
            identifier,
            email=req.email,
            username=req.username,
            password=req.password,
            token=req.token,
            role=req.role,
            login_url=req.login_url,
            target_asset=req.target_asset,
            notes=req.notes,
            sync_remote=True,
        )
        if not res.get("ok"):
            raise HTTPException(status_code=404 if "not found" in str(res.get("error", "")).lower() else 400, detail=res.get("error"))
        b = res["bounty"]
        await rt.hub.broadcast(
            "bounty_document_created",
            {
                "bounty_id": b.get("bounty_id", ""),
                "slug": b["slug"],
                "program_name": b["program_name"],
                "last_updated": b["last_updated"],
            },
        )
        return res

    @app.get("/api/profiles/{slug}")
    async def get_profiled_application(slug: str):
        prof = rt.profile_library.get_profile(slug)
        if prof is None:
            raise HTTPException(status_code=404, detail=f"Profile '{slug}' not found")
        return {"profile": prof, "repo": rt.profile_library.get_repo_status()}

    @app.get("/api/profiles/{slug}/raw")
    async def get_profiled_application_markdown(slug: str):
        prof = rt.profile_library.get_profile(slug)
        if prof is None:
            raise HTTPException(status_code=404, detail=f"Profile '{slug}' not found")
        return PlainTextResponse(str(prof.get("markdown", "")), media_type="text/markdown; charset=utf-8")

    @app.post("/api/profiles/{slug}/retest")
    async def retest_profiled_application(slug: str, req: RetestProfileRequest):
        prof = rt.profile_library.get_profile(slug)
        if prof is None:
            raise HTTPException(status_code=404, detail=f"Profile '{slug}' not found")
        target = str(prof["target"])
        kind = str(prof.get("kind") or "url")
        cmd_prefix = "/pen-test-app" if kind == "url" else "/pen-test-device"
        prompt = f"{cmd_prefix} {target}"
        if req.additional_info.strip():
            prompt += f"\n\nAdditional operator instructions:\n{req.additional_info.strip()}"
        extra_cidrs = [x.strip() for x in req.extra_allowlist if "/" in x]
        extra_hosts = [x.strip() for x in req.extra_allowlist if x.strip() and "/" not in x]
        start_req = StartMissionRequest(
            prompt=prompt,
            target=target,
            autonomy_mode=req.autonomy_mode,
            offensive_mode=(req.offensive_mode or rt.config.offensive.default_mode),
            written_authorization_ref="operator-retest-profile",
            max_hours=req.max_hours,
            max_iterations=req.max_iterations,
            max_steps=req.max_steps,
            cidrs=extra_cidrs,
            hosts=extra_hosts,
            urls=[target] if target.startswith(("http://", "https://")) else [],
            attachments=req.attachments[:5],
            additional_context=req.additional_info.strip(),
            bounty_id=str(prof.get("bounty_id") or ""),
        )
        started = await create_and_start_mission(start_req)
        await rt.hub.broadcast("target_detected", {"target": target, "mission_id": started["mission_id"]})
        return {**started, "target": target, "slug": slug}

    @app.get("/api/doctor")
    async def get_host_doctor(refresh: bool = Query(default=False)):
        diag = rt.onboarding.doctor.diagnose(
            extra_llm_endpoints=[rt.router.config.base_url],
            refresh=refresh,
        )
        return diag.to_dict()

    @app.post("/api/doctor/refresh")
    async def refresh_host_doctor():
        from harness.core.host_doctor import clear_probe_cache

        clear_probe_cache()
        diag = rt.onboarding.doctor.diagnose(
            extra_llm_endpoints=[rt.router.config.base_url],
            refresh=True,
        )
        return diag.to_dict()

    @app.get("/api/architecture")
    async def get_architecture(refresh: bool = Query(default=False)):
        from harness.core.attack_catalog import build_live_attack_catalog

        snap = rt.chat_agent.get_architecture_snapshot(refresh=refresh)
        # Overlay active (or most recent) MissionOrchestrator tool/hypotheses/plan state
        active_orchs = [
            o for o in rt.missions.values()
            if o.status.value not in ("COMPLETE", "STOPPED", "FAILED")
        ]
        target_orch = active_orchs[-1] if active_orchs else (list(rt.missions.values())[-1] if rt.missions else None)
        if target_orch is not None and not rt.chat_agent.is_running:
            orch = target_orch
            is_live = orch.status.value not in ("COMPLETE", "STOPPED", "FAILED")
            act = orch.get_activity_snapshot()
            active_tool = str(act.get("tool") or "") if is_live else ""
            snap["core"]["active_phase"] = act.get("phase", "IDLE") if is_live else orch.status.value
            snap["core"]["active_tool"] = active_tool
            snap["core"]["target"] = orch.target

            tries = orch.store.list_tries(orch.mission_id)
            hyps = orch.store.list_hypotheses(orch.mission_id)
            completed_tools: set[str] = {str(tr.get("tool_name") or "").lower() for tr in tries if tr.get("tool_name")}
            completed_layers: set[str] = set()
            active_layers: set[str] = set()
            planned_layers: set[str] = set()
            planned_tools: set[str] = set()

            # Include planned tools/harnesses from Phase-0c AssessmentPlan
            aplan = getattr(orch, "assessment_plan", None)
            if aplan is not None and is_live:
                for st in (getattr(aplan, "selected_tools", None) or []):
                    tname = str(st.get("tool") if isinstance(st, dict) else st).strip().lower()
                    if tname and tname not in completed_tools:
                        planned_tools.add(tname)
                for sh in (getattr(aplan, "selected_harnesses", None) or []):
                    hname = str(sh.get("name") if isinstance(sh, dict) else sh).strip().lower()
                    if hname and hname not in completed_tools:
                        planned_tools.add(hname)

            for h in hyps:
                h_status = str(h.get("status") or "").upper()
                h_layer = str(h.get("layer") or "").lower()
                if not h_layer:
                    continue
                if h_status == "ACTIVE" and is_live:
                    active_layers.add(h_layer)
                elif h_status == "PENDING" and is_live:
                    planned_layers.add(h_layer)
                elif h_status in ("EXHAUSTED", "VERIFIED", "COMPLETED"):
                    completed_layers.add(h_layer)

            # Overlay live RUNNING / PLANNED / COMPLETED statuses onto every tool block
            for t in snap["tools"]:
                t_low = str(t["tool"]).lower()
                t_aliases = {t_low, *(str(a).lower() for a in (t.get("aliases") or []))}
                if active_tool and active_tool.lower() in t_aliases:
                    t["status"] = "RUNNING"
                    t["active_detail"] = act.get("detail", "")
                elif t_aliases & planned_tools:
                    t["status"] = "PLANNED"
                elif t_aliases & completed_tools:
                    t["status"] = "COMPLETED"
                    t["run_count"] = sum(1 for tr in tries if str(tr.get("tool_name") or "").lower() in t_aliases)

            snap["attack_types"] = build_live_attack_catalog(
                tools_catalog=snap["tools"],
                active_tool=active_tool,
                active_layers=active_layers,
                planned_layers=planned_layers,
                planned_tools=planned_tools,
                completed_layers=completed_layers,
                completed_tools=completed_tools,
            )

            # Build mission chronological plan from tries + open hypotheses
            mission_plan: list[dict[str, Any]] = []
            for idx, tr in enumerate(tries, 1):
                mission_plan.append(
                    {
                        "step": idx,
                        "tool": tr["tool_name"],
                        "target": orch.target,
                        "args": [],
                        "status": "ERROR" if tr["outcome_class"] in ("SYNTAX_OR_ENV_ERR", "TIMEOUT", "SCOPE_BLOCKED") else "DONE",
                        "rationale": tr.get("lesson_learned") or tr.get("outcome_class"),
                        "duration_s": round(float(tr.get("duration_s") or 0.0), 1),
                        "adapted": False,
                    }
                )
            next_step = len(mission_plan) + 1
            for h in hyps:
                if h["status"] in ("PENDING", "ACTIVE"):
                    mission_plan.append(
                        {
                            "step": next_step,
                            "tool": h["layer"],
                            "target": orch.target,
                            "args": [],
                            "status": "RUNNING" if (h["status"] == "ACTIVE" and is_live) else "PLANNED",
                            "rationale": h["title"],
                            "duration_s": None,
                            "adapted": "Follow-up" in h["title"],
                        }
                    )
                    next_step += 1
            if mission_plan:
                snap["plan"] = mission_plan
        return snap

    @app.get("/api/attacks")
    async def get_attack_types():
        snap = await get_architecture()
        return {
            "attack_types": snap.get("attack_types") or [],
            "tools": snap.get("tools") or [],
            "core": snap.get("core") or {},
        }

    # --- Missions & Live Orchestrator Controls ---
    @app.get("/api/session-history")
    async def list_session_history(request: Request):
        local_request(request)
        async with history_lock:
            sessions = await asyncio.to_thread(rt.session_history.list, set(rt.missions))
        return {"sessions": sessions}

    @app.get("/api/session-history/{mission_id}")
    async def get_session_history(mission_id: str, request: Request):
        local_request(request)
        async with history_lock:
            if mission_id in rt.missions:
                raise HTTPException(409, "This session is still managed by the running harness")
            try:
                return await asyncio.to_thread(rt.session_history.transcript, mission_id)
            except FileNotFoundError as exc:
                raise HTTPException(404, "Archived session not found") from exc

    @app.delete("/api/session-history/{mission_id}")
    async def remove_session_history(mission_id: str, request: Request):
        local_mutation(request)
        async with history_lock:
            if mission_id in rt.missions:
                raise HTTPException(409, "This session is still managed by the running harness")
            try:
                await asyncio.to_thread(rt.session_history.remove, mission_id)
            except FileNotFoundError as exc:
                raise HTTPException(404, "Archived session not found") from exc
            except (OSError, sqlite3.Error) as exc:
                raise HTTPException(500, "Could not finish removing the archived session. Try again.") from exc
        return {"removed": mission_id}

    @app.get("/api/missions")
    async def list_missions():
        items = []
        for mid, orch in rt.missions.items():
            m = orch.store.get_mission(mid) or {}
            items.append(
                {
                    "mission_id": mid,
                    "target": m.get("target", orch.target),
                    "status": orch.status.value,
                    "autonomy_mode": orch.gate.mode.value,
                    "findings_count": len(orch.store.list_findings(mid)),
                    "tries_count": len(orch.store.list_tries(mid)),
                }
            )
        return {"missions": items}

    @app.post("/api/missions")
    async def create_and_start_mission(req: StartMissionRequest):
        mission_id = f"m-{uuid.uuid4().hex[:8]}"
        hosts: list[str] = []
        urls = list(dict.fromkeys(u.strip() for u in req.urls if u.strip()))
        for raw_h in req.hosts:
            item = raw_h.strip()
            if not item:
                continue
            if item.startswith(("http://", "https://")):
                if item not in urls:
                    urls.append(item)
                parsed_host = (urlparse(item).hostname or "").strip().lower()
                if parsed_host and parsed_host not in hosts:
                    hosts.append(parsed_host)
            elif item not in hosts:
                hosts.append(item)
        if req.target.startswith(("http://", "https://")) and req.target not in urls:
            urls.append(req.target)
        elif not req.cidrs and not req.domains and not req.ssids and not req.local_paths and req.target not in hosts:
            hosts.append(req.target)

        try:
            mode = (req.offensive_mode or rt.config.offensive.default_mode).strip().lower()
            if mode not in OFFENSIVE_MODE_POLICY:
                raise HTTPException(
                    status_code=400,
                    detail=f"Unknown offensive_mode '{req.offensive_mode}'. Must be one of {sorted(OFFENSIVE_MODE_POLICY)}",
                )
            # Destructive stance is only taken when the operator explicitly opts in with a
            # recorded written_authorization_ref (full-spectrum); everything else stays read-safe.
            destructive = mode == OffensiveMode.FULL_SPECTRUM.value and len(req.written_authorization_ref.strip()) >= 3
            allowlist = Allowlist(
                mission_id=mission_id,
                owner_type=req.owner_type,
                written_authorization_ref=req.written_authorization_ref,
                offensive_mode=mode,
                non_destructive_only=not destructive,
                allow_destructive=destructive,
                cidrs=req.cidrs,
                hosts=hosts,
                domains=req.domains,
                urls=urls,
                ssids=req.ssids,
                local_paths=req.local_paths,
                excluded_hosts=req.excluded_hosts,
                max_rps=(
                    float(req.max_rps)
                    if req.max_rps is not None and req.max_rps > 0
                    else rt.config.runner.default_rate_limit_rps
                ),
            )
            resolved_bid = (req.bounty_id or "").strip().upper()
            if not resolved_bid:
                matched_b = rt.bounty_library.find_bounty_for_target(req.target)
                if matched_b is not None:
                    resolved_bid = str(matched_b.get("bounty_id") or "").upper()
            orch = MissionOrchestrator(
                mission_id=mission_id,
                prompt=req.prompt,
                target=req.target,
                allowlist=allowlist,
                config=rt.config,
                mission_dir=rt.missions_dir / mission_id,
                autonomy_mode=req.autonomy_mode,
                max_hours=req.max_hours,
                max_iterations=req.max_iterations,
                router=rt.router,
                playbook_store=rt.playbook_store,
                event_logger=rt.event_logger,
                resource_guard=rt.resource_guard,
                custom_executor=rt.custom_executor,
                on_ui_event=rt.hub.broadcast,
                profile_library=rt.profile_library,
                bounty_library=rt.bounty_library,
                bounty_report_library=rt.bounty_report_library,
                operator_attachments=[a.model_dump() for a in req.attachments[:5]],
                additional_context=req.additional_context,
                bounty_id=resolved_bid,
                http_required_headers=req.http_required_headers,
                http_program_key=req.http_program_key,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        rt.missions[mission_id] = orch
        task = asyncio.create_task(orch.run(max_steps=req.max_steps))
        rt.mission_tasks[mission_id] = task
        return {
            "mission_id": mission_id,
            "status": orch.status.value,
            "autonomy_mode": orch.gate.mode.value,
            **orch._limits_payload(),
        }

    def _get_orch(mission_id: str) -> MissionOrchestrator:
        orch = rt.missions.get(mission_id)
        if orch is None:
            raise HTTPException(status_code=404, detail=f"Mission '{mission_id}' not found")
        return orch

    # TASK-15 routes retain mission ownership and use the runner's persistent service.
    from harness.core.http_experiments import ReplayManifest, ExperimentError, sanitized
    from harness.tools.poc_sandbox import SandboxSpec

    @app.get("/repeater")
    async def repeater_workspace():
        return FileResponse(STATIC_DIR / "repeater.html")

    @app.get("/api/missions/{mission_id}/captures")
    async def list_replay_captures(mission_id: str, limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0)):
        orch = _get_orch(mission_id)
        return {"captures": sanitized(orch.store.list_captured_traffic(mission_id, limit=limit, offset=offset))}

    @app.post("/api/missions/{mission_id}/replays")
    async def replay_request(mission_id: str, request: Request):
        local_mutation(request)
        raw = await request.body()
        if len(raw) > 262144:
            raise HTTPException(413, "Manifest too large")
        try:
            manifest = ReplayManifest.model_validate_json(raw)
            return await asyncio.to_thread(_get_orch(mission_id).runner.http_service().replay, manifest)
        except (ValueError, PermissionError) as exc:
            raise HTTPException(400, detail={"error_kind": getattr(exc, "kind", "INVALID_REQUEST")})

    @app.get("/api/missions/{mission_id}/replays")
    async def list_replays(mission_id: str):
        return {"replays": _get_orch(mission_id).store.list_http_replays(mission_id)}

    @app.get("/api/missions/{mission_id}/replays/{replay_id}")
    async def replay_detail(mission_id: str, replay_id: str):
        row = _get_orch(mission_id).store.get_http_replay(mission_id, replay_id)
        if row is None:
            raise HTTPException(404, "Replay not found")
        return row

    @app.get("/api/missions/{mission_id}/sandbox/doctor")
    async def sandbox_doctor(mission_id: str):
        return await asyncio.to_thread(_get_orch(mission_id).runner.sandbox_manager().doctor)

    @app.post("/api/missions/{mission_id}/poc-runs")
    async def start_poc_run(mission_id: str, request: Request):
        local_mutation(request)
        raw = await request.body()
        if len(raw) > 262144:
            raise HTTPException(413, "Script too large")
        try:
            spec = SandboxSpec.model_validate_json(raw)
            return await asyncio.to_thread(_get_orch(mission_id).runner.sandbox_manager().start, spec)
        except ValueError as exc:
            raise HTTPException(400, detail={"error_kind": getattr(exc, "kind", "INVALID_REQUEST")})

    @app.get("/api/missions/{mission_id}/poc-runs/{run_id}")
    async def poc_run_detail(mission_id: str, run_id: str):
        row = _get_orch(mission_id).store.get_poc_run(mission_id, run_id)
        if row is None:
            raise HTTPException(404, "Run not found")
        return row

    @app.post("/api/missions/{mission_id}/poc-runs/{run_id}/cancel")
    async def cancel_poc_run(mission_id: str, run_id: str, request: Request):
        local_mutation(request)
        orch = _get_orch(mission_id)
        if orch.store.get_poc_run(mission_id, run_id) is None:
            raise HTTPException(404, "Run not found")
        return {"cancelled": orch.runner.sandbox_manager().cancel(run_id)}

    @app.get("/api/missions/{mission_id}")
    async def get_mission(mission_id: str):
        orch = _get_orch(mission_id)
        return {
            "mission": orch.store.get_mission(mission_id),
            "status": orch.status.value,
            "activity": orch.get_activity_snapshot(),
            "autonomy_mode": orch.gate.mode.value,
            "step_num": orch.step_num,
            "context_tokens": orch.context_compiler.last_compiled_tokens,
            "context_window": rt.config.llm.context_window_tokens,
            "compaction_count": orch.store.count_checkpoints(mission_id),
            "assessment_plan": orch.assessment_plan.to_dict() if orch.assessment_plan is not None else None,
            "bounty_reports": [
                {k: v for k, v in r.items() if k != "markdown"}
                for r in orch.bounty_reports_created
            ],
            "chat_messages": orch.store.list_chat_messages(mission_id),
            "hypotheses": orch.store.list_hypotheses(mission_id),
            "tries": orch.store.list_tries(mission_id),
            "findings": orch.store.list_findings(mission_id),
            "approvals": orch.store.list_approvals(mission_id),
            "lessons": orch.store.list_lessons(mission_id, limit=30),
            "assets": orch.store.list_assets(mission_id),
            "report_paths": {k: str(v) for k, v in orch.last_report_paths.items()},
        }

    @app.get("/api/missions/{mission_id}/coverage")
    async def get_mission_coverage(mission_id: str):
        orch = _get_orch(mission_id)
        snap = orch.coverage.snapshot(mission_id)
        return {
            "mission_id": mission_id,
            "iterations": orch.iterations_counted,
            "iteration_floor": rt.config.mission.min_iterations,
            "iteration_ceiling": orch.max_iterations,
            **orch._limits_payload(),
            "wave": orch.current_wave,
            **snap,
        }

    @app.get("/api/missions/{mission_id}/profile")
    async def get_mission_profile(mission_id: str):
        orch = _get_orch(mission_id)
        profile = TargetProfiler.load_existing(orch.mission_dir)
        constraints = orch.store.list_constraints(mission_id)
        ledger_tail = ResultsLedger(orch.mission_dir / "results.tsv").read_rows(limit=40)
        if profile is None and not constraints and not ledger_tail:
            return {"mission_id": mission_id, "profile": None, "constraints": [], "results": []}
        return {"mission_id": mission_id, "profile": profile, "constraints": constraints, "results": ledger_tail}

    @app.post("/api/missions/{mission_id}/steer")
    async def steer_mission(mission_id: str, req: SteerRequest):
        orch = _get_orch(mission_id)
        orch.steer(req.message)
        await rt.hub.broadcast("chat", {"mission_id": mission_id, "role": "operator", "content": req.message})
        return {"ok": True}

    @app.post("/api/missions/{mission_id}/mode")
    async def switch_mode(mission_id: str, req: ModeRequest):
        orch = _get_orch(mission_id)
        auto_resolved = orch.set_autonomy_mode(req.autonomy_mode)
        for aid in auto_resolved:
            await rt.hub.broadcast(
                "approval_resolved",
                {"mission_id": mission_id, "approval_id": aid, "decision": "APPROVED"},
            )
        await rt.hub.broadcast(
            "mode_changed",
            {
                "mission_id": mission_id,
                "autonomy_mode": req.autonomy_mode.value,
                "auto_resolved_approvals": auto_resolved,
            },
        )
        return {
            "autonomy_mode": orch.gate.mode.value,
            "auto_resolved_approvals": auto_resolved,
        }

    @app.post("/api/missions/{mission_id}/pause")
    async def pause_mission(mission_id: str):
        orch = _get_orch(mission_id)
        orch.pause()
        await rt.hub.broadcast("status_change", {"mission_id": mission_id, "status": orch.status.value})
        return {"status": orch.status.value}

    @app.post("/api/missions/{mission_id}/resume")
    async def resume_mission(mission_id: str):
        orch = _get_orch(mission_id)
        orch.resume()
        await rt.hub.broadcast("status_change", {"mission_id": mission_id, "status": orch.status.value})
        return {"status": orch.status.value}

    @app.post("/api/missions/{mission_id}/stop")
    async def stop_mission(mission_id: str):
        orch = _get_orch(mission_id)
        orch.stop(reason="operator_stop")
        rt.event_logger.info(
            EventCategory.SERVER,
            "MISSION_STOP_REQUESTED",
            "Operator requested mission stop.",
            mission_id=mission_id,
            component="server",
        )
        return {"status": "STOPPING"}

    @app.post("/api/missions/{mission_id}/approvals/{approval_id}")
    async def resolve_approval(mission_id: str, approval_id: int, req: ApprovalResolutionRequest):
        orch = _get_orch(mission_id)
        res = orch.gate.resolve(
            approval_id,
            req.decision,
            edited_args=req.edited_args,
            operator_note=req.operator_note,
        )
        await rt.hub.broadcast(
            "approval_resolved",
            {"mission_id": mission_id, "approval_id": approval_id, "decision": res.decision.value},
        )
        return {"approval_id": approval_id, "decision": res.decision.value}

    @app.get("/api/missions/{mission_id}/artifacts/{filename}")
    async def read_artifact(mission_id: str, filename: str):
        orch = _get_orch(mission_id)
        safe = Path(filename).name
        fpath = orch.evidence_store.dir / safe
        if not fpath.exists():
            raise HTTPException(status_code=404, detail="Artifact not found")
        return PlainTextResponse(fpath.read_text(encoding="utf-8", errors="replace"))

    # --- Operator-Assisted Login ("Login Once") Session Broker (TASK-11) ---
    def _resolve_session_mission(mission_id: str | None) -> tuple[str, Path, Allowlist | None]:
        mid = (mission_id or "").strip()
        if mid and mid in rt.missions:
            orch = rt.missions[mid]
            return mid, orch.mission_dir, orch.scope_guard.allowlist
        if not mid and rt.missions:
            latest_id = next(reversed(rt.missions))
            orch = rt.missions[latest_id]
            return latest_id, orch.mission_dir, orch.scope_guard.allowlist
        effective_id = mid or "default"
        return effective_id, rt.runtime_dir / "missions" / effective_id, None

    def _log_assisted_login(action: str, mission_id: str, status_code: int) -> None:
        log = rt.event_logger.warning if status_code >= 400 else rt.event_logger.info
        log(
            EventCategory.SERVER,
            "ASSISTED_LOGIN_REQUEST",
            f"Assisted login {action} returned HTTP {status_code}.",
            mission_id=mission_id,
            component="session_broker",
            details={"action": action, "status_code": status_code},
        )

    @app.post("/api/sessions/assisted-login/start")
    async def start_assisted_login(req: AssistedLoginStartRequest):
        mid, m_dir, allowlist = _resolve_session_mission(req.mission_id)
        try:
            res = await asyncio.to_thread(
                rt.session_broker.start,
                target_url=req.target_url,
                account_label=req.account_label,
                mission_id=mid,
                mission_dir=m_dir,
                allowlist=allowlist,
                headless=req.headless,
            )
        except ValueError as exc:
            _log_assisted_login("start", mid, 400)
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception:
            _log_assisted_login("start", mid, 500)
            raise HTTPException(status_code=500, detail="The login window could not be opened.") from None
        _log_assisted_login("start", mid, 200)
        await rt.hub.broadcast("session_broker_update", {"action": "start", **res})
        return res

    @app.post("/api/sessions/assisted-login/capture")
    async def capture_assisted_login(req: AssistedLoginCaptureRequest):
        mid, _m_dir, _allowlist = _resolve_session_mission(req.mission_id)
        try:
            res = await asyncio.to_thread(
                rt.session_broker.capture,
                account_label=req.account_label,
                mission_id=mid,
                session_id=req.session_id,
            )
        except LookupError:
            _log_assisted_login("capture", mid, 404)
            raise HTTPException(status_code=404, detail="No active assisted login was found.") from None
        except Exception:
            _log_assisted_login("capture", mid, 500)
            raise HTTPException(status_code=500, detail="The assisted login handoff failed.") from None
        _log_assisted_login("capture", mid, 200)
        await rt.hub.broadcast("session_broker_update", {"action": "capture", **res})
        return res

    @app.post("/api/sessions/assisted-login/cancel")
    async def cancel_assisted_login(req: AssistedLoginCancelRequest):
        mid, _m_dir, _allowlist = _resolve_session_mission(req.mission_id)
        try:
            res = await asyncio.to_thread(
                rt.session_broker.cancel,
                account_label=req.account_label,
                mission_id=mid,
                session_id=req.session_id,
            )
        except Exception:
            _log_assisted_login("cancel", mid, 500)
            raise HTTPException(status_code=500, detail="The assisted login could not be cancelled.") from None
        _log_assisted_login("cancel", mid, 200)
        await rt.hub.broadcast("session_broker_update", {"action": "cancel", **res})
        return res

    @app.get("/api/sessions/assisted-login/list")
    @app.get("/api/sessions/list")
    async def list_assisted_sessions(mission_id: str | None = None):
        mid, m_dir, _allowlist = _resolve_session_mission(mission_id)
        return rt.session_broker.list_sessions(mission_id=mid, mission_dir=m_dir)

    # --- Live Streaming (WebSocket + SSE) ---
    @app.websocket("/ws")
    async def websocket_endpoint(ws: WebSocket):
        await rt.hub.register_ws(ws)
        try:
            while True:
                await ws.receive_text()
        except WebSocketDisconnect:
            rt.hub.unregister_ws(ws)

    @app.get("/api/stream")
    async def sse_stream():
        q = rt.hub.register_sse()

        async def _gen():
            try:
                while True:
                    msg = await q.get()
                    yield f"data: {json.dumps(msg)}\n\n"
            finally:
                rt.hub.unregister_sse(q)

        return StreamingResponse(_gen(), media_type="text/event-stream")

    return app
