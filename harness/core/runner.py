"""Inner Tool-Execution & Recovery Loop (scope-guard, anti-loop, retries, stealth switch, heartbeats)."""

from __future__ import annotations

import asyncio
import http.cookies
import hashlib
import json
import time
import uuid
from pathlib import Path
from typing import Any, Awaitable, Callable

from harness.adapters.base import ToolAdapter
from harness.adapters.registry import AdapterRegistry
from harness.config import RunnerConfig
from harness.core.event_log import EventCategory, EventLogger
from harness.core.memory import MissionStore
from harness.core.redaction import redact_cli_args, redact_secrets_in_text
from harness.core.resource_guard import ResourceGuard
from harness.core.verifiers import EvidenceStore
from harness.llm.router import LlamaSwapRouter
from harness.models import PlannedAction, RiskLevel, StructuredToolResult
from harness.policy.scope_guard import ScopeGuard, ScopeViolationError


# Injectable executor signature for built-in probes or unit tests:
# async def executor(adapter, target, args, timeout_s) -> (exit_code, stdout, stderr, timed_out)
ToolExecutorFn = Callable[
    [ToolAdapter, str, list[str], float],
    Awaitable[tuple[int, str, str, bool]],
]


def compute_command_hash(tool: str, target: str, args: list[str]) -> str:
    normalized = json.dumps(
        {"tool": tool.strip().lower(), "target": target.strip().lower(), "args": [a.strip() for a in args]},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


class ToolRunner:
    """Executes one PlannedAction with hard scope enforcement, anti-loop, and 1..3 recovery."""

    def __init__(
        self,
        *,
        config: RunnerConfig,
        store: MissionStore,
        scope_guard: ScopeGuard,
        adapters: AdapterRegistry,
        evidence_store: EvidenceStore,
        resource_guard: ResourceGuard,
        router: LlamaSwapRouter | None = None,
        event_logger: EventLogger | None = None,
        tools_root: Path | None = None,
        custom_executor: ToolExecutorFn | None = None,
        on_heartbeat: Callable[[dict[str, Any]], Awaitable[None] | None] | None = None,
        replay_below_floor: Callable[[], bool] | None = None,
        extra_env_overrides: dict[str, str] | None = None,
    ) -> None:
        self._http_replay_service = None
        self._poc_manager = None
        self.config = config
        self.store = store
        self.scope_guard = scope_guard
        self.adapters = adapters
        self.evidence_store = evidence_store
        self.resource_guard = resource_guard
        self.router = router
        self.event_logger = event_logger
        self.tools_root = tools_root
        self._custom_executor = custom_executor
        # Below the iteration floor, one replay per command per wave is allowed: a wave
        # brings new knowledge (profile, assets, constraints), so re-testing a known
        # command is a legitimate new experiment. reset_replay_allowance() re-arms it.
        self._replay_below_floor = replay_below_floor
        self._replayed_hashes: set[str] = set()
        self._on_heartbeat = on_heartbeat
        self._extra_env_overrides: dict[str, str] = dict(extra_env_overrides or {})

    def http_service(self):
        """One trusted transport per mission; never accept mission paths from manifests."""
        if self._http_replay_service is None:
            from harness.tools.http_repeater import ReplayService
            self._http_replay_service = ReplayService(
                self.store, self.scope_guard, program_key=self.config.http_program_key,
                program_writes=self.config.http_program_writes,
                mission_writes=self.config.http_mission_writes,
                required_headers=self.config.http_required_headers,
                enabled=self.config.http_replay_enabled)
        return self._http_replay_service

    def sandbox_manager(self):
        if self._poc_manager is None:
            from harness.tools.poc_sandbox import SandboxManager
            self._poc_manager = SandboxManager(self.http_service(), enabled=self.config.poc_sandbox_enabled,
                                               image=self.config.poc_sandbox_image)
        return self._poc_manager

    def close_http_tools(self):
        if self._poc_manager:
            self._poc_manager.close()
        if self._http_replay_service:
            self._http_replay_service.close()

    async def _exec_http_experiment(self, adapter, args):
        from harness.core.http_experiments import ExperimentError, MAX_INPUT, ReplayManifest
        from harness.tools.poc_sandbox import SandboxSpec
        try:
            if len(args) != 2 or args[0] != '--manifest':
                raise ExperimentError('INVALID_REQUEST', 'Only --manifest mission-relative.json is accepted')
            root = self.store.mission_dir.resolve()
            path = (root / args[1]).resolve()
            if not path.is_relative_to(root) or path.stat().st_size > MAX_INPUT:
                raise ExperimentError('INVALID_REQUEST')
            data = path.read_bytes()
            if adapter.name == 'http_replay':
                manifest = ReplayManifest.model_validate_json(data)
                result = await asyncio.to_thread(self.http_service().replay, manifest)
            else:
                spec = SandboxSpec.model_validate_json(data)
                manager = self.sandbox_manager()
                run = await asyncio.to_thread(manager.start, spec)
                try:
                    while run['run_id'] in manager._active:
                        await asyncio.sleep(0.05)
                except asyncio.CancelledError:
                    manager.cancel(run['run_id'])
                    raise
                result = self.store.get_poc_run(self.scope_guard.allowlist.mission_id, run['run_id'])
            return (0 if not result.get('error_kind') and result.get('status') not in ('FAILED','TERMINATED') else 1,
                    json.dumps({'signals': result, 'candidate_findings': []}), '', False)
        except (ValueError, OSError, ScopeViolationError, http.cookies.CookieError) as exc:
            return 1, json.dumps({'signals': {'error_kind': getattr(exc, 'kind', 'INVALID_REQUEST')}}), '', False

    def set_extra_env_overrides(self, overrides: dict[str, str]) -> None:
        """Update secret/session environment variables injected into tool subprocesses (never logged)."""
        self._extra_env_overrides.update({str(k): str(v) for k, v in overrides.items() if v is not None and str(v) != ""})

    def reset_replay_allowance(self) -> None:
        """Re-arm one replay per command (called on each wave escalation)."""
        self._replayed_hashes.clear()

    async def _exec_subprocess(
        self,
        adapter: ToolAdapter,
        target: str,
        args: list[str],
        timeout_s: float,
    ) -> tuple[int, str, str, bool]:
        if adapter.name in ('http_replay', 'poc_sandbox_exec') and self._custom_executor is None:
            return await self._exec_http_experiment(adapter, args)
        if self._custom_executor is not None:
            return await self._custom_executor(adapter, target, args, timeout_s)

        env_overrides = {
            "KALI_MEM_LIMIT": self.config.heavy_docker_mem_limit if adapter.is_heavy else self.config.docker_mem_limit,
            "KALI_PIDS_LIMIT": str(self.config.docker_pids_limit),
        }
        if self._extra_env_overrides:
            env_overrides.update(self._extra_env_overrides)
        if adapter.name == "autorize_engine" and self.config.http_replay_enabled:
            # TASK-15 integration: the matrix subprocess must route every send through the
            # shared egress/broker/evidence service, never through its legacy direct client.
            env_overrides["REDLOOM_HTTP_REPLAY_ENABLED"] = "1"
            env_overrides["REDLOOM_HTTP_PROGRAM_KEY"] = str(self.config.http_program_key)
            env_overrides["REDLOOM_HTTP_PROGRAM_WRITES"] = "1" if self.config.http_program_writes else "0"
            env_overrides["REDLOOM_HTTP_MISSION_WRITES"] = "1" if self.config.http_mission_writes else "0"
        if self.router is not None:
            role_key = getattr(adapter, "role_key", "orchestrator")
            env_overrides["OPENAI_API_BASE"] = self.router.config.base_url
            env_overrides["OPENAI_API_KEY"] = self.router.config.api_key
            env_overrides["HARNESS_LLM_MODEL"] = self.router.get_model_for_role(role_key)

        effective_args = list(args)
        if (
            adapter.name == "auth_fuzz"
            and self.scope_guard.allowlist.allow_intrusive
            and "--allow-write" not in effective_args
        ):
            # Operator authorized intrusive/aggressive testing in ScopeGuard; enable write modes
            # (bootstrap, mass_assign, logic_abuse) so auth_fuzz doesn't no-op with write_not_allowed.
            effective_args.append("--allow-write")

        cmd, env = adapter.build_command(target, effective_args, tools_root=self.tools_root, env_overrides=env_overrides)
        child_id = f"child-{uuid.uuid4().hex[:8]}"
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
        except FileNotFoundError as exc:
            return 127, "", f"Binary not found: {cmd[0]} ({exc})", False

        self.resource_guard.register_child(child_id, adapter.name, pid=proc.pid, estimated_rss_mb=256.0)
        heartbeat_task: asyncio.Task[None] | None = None

        async def _hb() -> None:
            started = time.monotonic()
            while True:
                await asyncio.sleep(15.0)
                if self._on_heartbeat:
                    payload = {
                        "tool": adapter.name,
                        "target": target,
                        "elapsed_s": round(time.monotonic() - started, 1),
                    }
                    r = self._on_heartbeat(payload)
                    if asyncio.iscoroutine(r):
                        await r

        if self._on_heartbeat is not None:
            heartbeat_task = asyncio.create_task(_hb())

        timed_out = False
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
            exit_code = int(proc.returncode or 0)
            return exit_code, stdout_b.decode("utf-8", errors="replace"), stderr_b.decode("utf-8", errors="replace"), False
        except asyncio.TimeoutError:
            timed_out = True
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), timeout=3.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            return 124, "", f"Tool '{adapter.name}' timed out after {timeout_s}s", timed_out
        finally:
            if heartbeat_task is not None:
                heartbeat_task.cancel()
            self.resource_guard.unregister_child(child_id)

    @staticmethod
    def _deterministic_flag_repair(tool_name: str, bad_args: list[str], err_text: str) -> list[str] | None:
        """Fast, exact deterministic repairs for known tool flag errors (httpx, katana, etc.)."""
        repaired = list(bad_args)
        tlow = tool_name.lower()
        if tlow == "httpx" and "-tls" in repaired:
            repaired = ["-tls-grab" if a == "-tls" else a for a in repaired]
        if tlow == "katana" and "-kf" in repaired:
            idx = repaired.index("-kf")
            if idx + 1 < len(repaired) and repaired[idx + 1] not in ("all", "robotstxt", "sitemapxml"):
                repaired[idx + 1] = "all"
        if repaired != bad_args:
            return repaired
        return None

    async def _repair_syntax_args(self, adapter: ToolAdapter, bad_args: list[str], error_text: str) -> list[str] | None:
        """One-shot CLI flag repair when a tool exits with SYNTAX_ERR."""
        det = self._deterministic_flag_repair(adapter.name, bad_args, error_text)
        if det is not None:
            return det
        if self.router is not None:
            try:
                resp = await self.router.chat(
                    role="utility_compactor",
                    messages=[
                        {"role": "system", "content": "Repair the CLI flag error. Return JSON {\"args\": [\"...\"]}."},
                        {"role": "user", "content": f"Tool: {adapter.name}\nFailed args: {bad_args}\nError: {error_text[:600]}"},
                    ],
                    json_schema={"type": "object", "required": ["args"], "properties": {"args": {"type": "array", "items": {"type": "string"}}}},
                    temperature=0.0,
                    max_tokens=150,
                )
                if resp.parsed_json and isinstance(resp.parsed_json.get("args"), list):
                    return [str(x) for x in resp.parsed_json["args"]]
            except Exception:
                pass
        # Deterministic fallback repair: drop unrecognized --bad-* / -invalid* flags
        repaired = [a for a in bad_args if "invalid" not in a.lower() and "bad" not in a.lower()]
        return repaired if repaired != bad_args else None

    async def execute(
        self,
        mission_id: str,
        step_num: int,
        action: PlannedAction,
    ) -> tuple[StructuredToolResult, str, str | None]:
        """Run the inner 1..3 recovery loop.

        Returns (StructuredToolResult, command_hash, special_status)
        where special_status is None, 'DUPLICATE_TRY', 'SCOPE_BLOCKED', or 'DEFERRED_RAM'.
        """
        adapter = self.adapters.get(action.tool)
        current_args = list(action.args)
        timeout_s = float(self.config.heavy_timeout_s if adapter.is_heavy else self.config.quick_timeout_s)
        repaired_once = False
        stealth_switched = False
        last_result: StructuredToolResult | None = None
        last_hash = compute_command_hash(action.tool, action.target, current_args)

        for attempt in range(1, (1 if adapter.name in ("http_replay", "poc_sandbox_exec") else self.config.max_retries) + 1):
            try:
                built_cmd, _built_env = adapter.build_command(
                    action.target,
                    current_args,
                    tools_root=self.tools_root,
                )
                canonical_args = built_cmd[1:] if len(built_cmd) > 1 else current_args
            except Exception:
                canonical_args = current_args
            last_hash = compute_command_hash(adapter.name, action.target, canonical_args)

            # 1. Hard scope-guard + non-destructive check BEFORE anything else
            try:
                self.scope_guard.authorize(
                    tool=action.tool,
                    target=action.target,
                    args=current_args,
                    intrusive=(action.risk_level == RiskLevel.INTRUSIVE),
                    apply_rate_limit=adapter.name not in ("http_replay", "poc_sandbox_exec"),
                )
            except ScopeViolationError as exc:
                if self.event_logger:
                    self.event_logger.info(
                        EventCategory.SCOPE,
                        "SCOPE_BLOCKED",
                        f"Scope-guard blocked {action.tool} on {action.target}: {exc}",
                        mission_id=mission_id,
                        component=action.component,
                        details={"args": redact_cli_args(current_args), "risk_level": action.risk_level.value},
                    )
                res = StructuredToolResult(
                    tool_name=action.tool,
                    target=action.target,
                    args=current_args,
                    exit_code=126,
                    duration_s=0.0,
                    raw_stderr=str(exc),
                    error_kind="SCOPE_BLOCKED",
                    summary_text=f"Blocked by scope-guard: {exc}",
                )
                return res, last_hash, "SCOPE_BLOCKED"

            # 2. Anti-loop duplicate command check
            prior = self.store.find_try_by_hash(mission_id, last_hash)
            if prior is not None and self._replay_below_floor is not None and self._replay_below_floor() and last_hash not in self._replayed_hashes:
                # Wave re-test: identical command, but new wave knowledge — run it once this wave.
                self._replayed_hashes.add(last_hash)
            elif prior is not None:
                if self.event_logger:
                    self.event_logger.info(
                        EventCategory.TOOL,
                        "TOOL_DUPLICATE_BLOCKED",
                        f"Anti-loop blocked duplicate command '{action.tool}' on '{action.target}' (see try #{prior['id']})",
                        mission_id=mission_id,
                        component=action.component,
                    )
                res = StructuredToolResult(
                    tool_name=action.tool,
                    target=action.target,
                    args=current_args,
                    exit_code=0,
                    duration_s=0.0,
                    error_kind="DUPLICATE_TRY",
                    summary_text=f"DUPLICATE_TRY (see try_id {prior['id']})",
                )
                return res, last_hash, "DUPLICATE_TRY"

            # 3. ResourceGuard pre-launch RAM gate
            can_run, ram_reason = self.resource_guard.can_launch_tool(action.tool)
            if not can_run:
                if self.event_logger:
                    self.event_logger.info(
                        EventCategory.RAM,
                        "TOOL_DEFERRED_RAM",
                        f"ResourceGuard deferred {action.tool}: {ram_reason}",
                        mission_id=mission_id,
                        component=action.component,
                    )
                res = StructuredToolResult(
                    tool_name=action.tool,
                    target=action.target,
                    args=current_args,
                    exit_code=75,
                    duration_s=0.0,
                    raw_stderr=ram_reason,
                    error_kind="DEFERRED_RAM",
                    summary_text=ram_reason,
                )
                return res, last_hash, "DEFERRED_RAM"

            # 4. Execute tool with timeout
            t0 = time.monotonic()
            safe_args = redact_cli_args(current_args)
            if self.event_logger:
                self.event_logger.info(
                    EventCategory.TOOL,
                    "TOOL_START",
                    f"Step {step_num} attempt {attempt}: {action.tool} on {action.target}",
                    mission_id=mission_id,
                    component=action.component,
                    details={"args": safe_args, "timeout_s": timeout_s, "risk_level": action.risk_level.value},
                )
            exit_code, stdout, stderr, timed_out = await self._exec_subprocess(
                adapter, action.target, current_args, timeout_s
            )
            duration_s = max(0.01, time.monotonic() - t0)

            parsed = adapter.parse_output(
                target=action.target,
                args=current_args,
                exit_code=exit_code,
                duration_s=duration_s,
                stdout=stdout,
                stderr=stderr,
                timed_out=timed_out,
            )

            # Offload raw output to disk + SHA256SUMS (with redacted CLI args in header)
            art_name = f"step{step_num:04d}_att{attempt}_{action.tool}.log"
            raw_blob = f"# tool={action.tool} target={action.target} args={safe_args} rc={exit_code}\n--- STDOUT ---\n{stdout}\n--- STDERR ---\n{stderr}\n"
            art_path, art_sha = self.evidence_store.write_artifact(art_name, raw_blob)
            parsed.artifact_path = str(art_path)
            parsed.artifact_sha256 = art_sha
            last_result = parsed

            if self.event_logger:
                el = self.event_logger
                el.info(
                    EventCategory.TOOL,
                    "TOOL_RESULT",
                    f"{action.tool} on {action.target} -> rc={exit_code} in {duration_s:.1f}s"
                    + (f" error={parsed.error_kind}" if parsed.error_kind else " ok"),
                    mission_id=mission_id,
                    component=action.component,
                    details={
                        "attempt": attempt,
                        "exit_code": exit_code,
                        "duration_s": round(duration_s, 2),
                        "error_kind": parsed.error_kind,
                        "findings": len(parsed.candidate_findings),
                        "assets": len(parsed.discovered_assets),
                        "endpoints": len(parsed.discovered_endpoints),
                        "summary": redact_secrets_in_text(parsed.summary_text)[:240],
                    },
                )
                el.debug(
                    EventCategory.TOOL,
                    "TOOL_RESULT_DETAIL",
                    f"{action.tool} raw output (step {step_num} attempt {attempt})",
                    mission_id=mission_id,
                    component=action.component,
                    details={
                        "args": safe_args,
                        "stdout_tail": el.clip(stdout[-2000:]) if stdout else "",
                        "stderr_tail": el.clip(stderr[-2000:]) if stderr else "",
                        "signals": parsed.signals,
                        "artifact": parsed.artifact_path,
                    },
                )

            # 5. Failure recovery logic
            if parsed.error_kind == "SYNTAX_ERR" and not repaired_once and attempt < self.config.max_retries:
                err_ctx = stderr.strip() or stdout.strip()
                repaired = await self._repair_syntax_args(adapter, current_args, err_ctx)
                if repaired is not None:
                    repaired_once = True
                    if self.event_logger:
                        self.event_logger.info(
                            EventCategory.TOOL,
                            "TOOL_SYNTAX_REPAIRED",
                            f"Repaired {action.tool} flags: {redact_cli_args(current_args)} -> {redact_cli_args(repaired)}",
                            mission_id=mission_id,
                            component=action.component,
                        )
                    current_args = repaired
                    continue

            if parsed.error_kind == "RATE_LIMITED" and not stealth_switched and attempt < self.config.max_retries:
                stealth_switched = True
                self.scope_guard.rate_limiter.set_rate(self.config.stealth_rate_limit_rps)
                stealth_args = adapter.to_stealth_args(current_args)
                if self.event_logger:
                    self.event_logger.warning(
                        EventCategory.TOOL,
                        "TOOL_RATE_LIMITED",
                        f"{action.tool} hit WAF/rate-limit on {action.target}; switching to stealth profile ({self.config.stealth_rate_limit_rps} rps)",
                        mission_id=mission_id,
                        component=action.component,
                    )
                if stealth_args != current_args:
                    current_args = stealth_args
                    continue

            if parsed.error_kind == "TIMEOUT" and self.event_logger:
                self.event_logger.warning(
                    EventCategory.TOOL,
                    "TOOL_TIMEOUT",
                    f"{action.tool} timed out after {timeout_s}s on {action.target}",
                    mission_id=mission_id,
                    component=action.component,
                )
            elif parsed.error_kind == "TOOL_CRASH" and self.event_logger:
                self.event_logger.error(
                    EventCategory.TOOL,
                    "TOOL_CRASH",
                    f"{action.tool} exited with code {exit_code} on {action.target}: {stderr[:200]}",
                    mission_id=mission_id,
                    component=action.component,
                )

            return parsed, last_hash, None

        assert last_result is not None
        return last_result, last_hash, None
