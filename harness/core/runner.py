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
from harness.adapters.surface import RUNNER_CONTEXT_FLAGS
from harness.config import RunnerConfig
from harness.core.capability_contract import contract_for_tool, unmet_needs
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


# 2026-12-14 live-run fix: a hard WAF checkpoint answers 403 to every probe; re-spawning a
# browser every step just to be blocked again burns the loop. After this many consecutive
# WAF/rate-limit verdicts for one tool+target, skip it fast for the cooldown window.
WAF_COOLDOWN_AFTER_HITS = 3
WAF_COOLDOWN_SECONDS = 300.0
# Login/auth and replay flows must never be gated off by a cooldown: the harness has to keep
# working across different apps even while one target has the operator blocked.
COOLDOWN_EXEMPT_TOOLS = frozenset({"auth_fuzz", "http_replay", "poc_sandbox_exec", "session_vault"})
# Precondition fast-skip (2026-12-15): a capability-contract need may suppress a tool only when the
# runtime facts prove it FALSE -- never merely unknown -- and only where that proven-false fact makes
# the call provably empty.  tool -> (facts that must ALL be false, eligible argv `--mode` values).
# A dead OAST listener alone is NOT enough: events the daemon already wrote to the mission artifacts
# stay certifiable, and `--mode daemon` is what STARTS the listener, so skipping the daemon would
# make the dead fact permanent.  Only a poll/events call with nothing registered and nowhere to
# land is provably empty, and even then it is charged like any other synthetic skip: no campaign
# iteration, no coverage.
SKIP_FACT_RULES: dict[str, tuple[frozenset[str], tuple[str, ...]]] = {
    "oast_daemon": (frozenset({"oast_listener_live", "oast_canaries_registered"}), ("poll", "events")),
}


def _fact_is_false(value: Any) -> bool:
    """A fact counts as false only when it was measured false; absent or None means UNKNOWN."""
    if isinstance(value, str):
        return value.strip().lower() in ("false", "0", "no")
    return value is False


class ToolRunner:
    """Executes one PlannedAction with hard scope enforcement, anti-loop, and 1..3 recovery."""

    #: Precondition code -> True/False, refreshed by the orchestrator each iteration from local
    #: state it can prove cheaply. A missing key means UNKNOWN: advisory prose in the catalog,
    #: never a skip. The orchestrator rebinds the attribute with a new dict, it never mutates.
    runtime_facts: dict[str, Any] = {}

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
        self._unavailable_tools: dict[str, str] = {}  # tool -> reason (missing binary); skips instead of re-crashing
        self._waf_hits: dict[str, int] = {}  # tool|target -> consecutive WAF/rate-limit verdicts
        self._waf_cooldown_until: dict[str, float] = {}  # tool|target -> monotonic deadline
        self._dropped_arg_noted: set[str] = set()  # tool|flag -> already reported once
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

    def _compliance_env(self) -> dict[str, str]:
        """Operator-mandated compliance headers (e.g. a bounty User-Agent that must carry the
        researcher contact email) that EVERY outbound request must carry. Exported to builtin tool
        subprocesses so both direct clients and the shared egress policy emit them — raw-socket
        tools such as race_engine build their own packets and would otherwise send a bare UA.
        Precedence is lowest: an explicit operator override still wins."""
        try:
            required = dict(self.config.http_required_headers or {})
        except (AttributeError, TypeError, ValueError):
            return {}
        if not required:
            return {}
        env = {"REDLOOM_HTTP_REQUIRED_HEADERS": json.dumps(required)}
        ua = next((str(v) for k, v in required.items() if str(k).lower() == "user-agent"), "")
        if ua:
            env["REDLOOM_USER_AGENT"] = ua
        return env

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

    def _runner_owned_args(self, adapter: ToolAdapter, args: list[str]) -> list[str]:
        binds_mission = getattr(adapter, "requires_mission_context", False)
        manages_writes = getattr(adapter, "auto_grant_write", False)
        if not binds_mission and not manages_writes:
            return list(args)

        effective_args: list[str] = []
        pending = iter(args)
        arg = next(pending, None)
        while arg is not None:
            flag, equals, _ = arg.strip().lower().partition("=")
            if binds_mission and flag in RUNNER_CONTEXT_FLAGS:
                arg = next(pending, None)
                if not equals and arg is not None and not arg.lstrip().startswith("-"):
                    arg = next(pending, None)
                continue
            if not (manages_writes and flag == "--allow-write"):
                effective_args.append(arg)
            arg = next(pending, None)

        if manages_writes and (
            self.scope_guard.allowlist.allow_intrusive
            and self.config.http_program_writes
            and self.config.http_mission_writes
        ):
            effective_args.append("--allow-write")
        if binds_mission:
            effective_args += ["--mission-dir", str(self.store.mission_dir)]
            effective_args += ["--mission-id", self.scope_guard.allowlist.mission_id]
            if self.tools_root is not None and "--tools-root" in getattr(adapter, "allowed_value_flags", ()):
                effective_args += ["--tools-root", str(self.tools_root)]
        return effective_args

    async def _exec_subprocess(
        self,
        adapter: ToolAdapter,
        target: str,
        args: list[str],
        timeout_s: float,
    ) -> tuple[int, str, str, bool]:
        if adapter.name in ('http_replay', 'poc_sandbox_exec') and self._custom_executor is None:
            return await self._exec_http_experiment(adapter, args)
        effective_args = self._runner_owned_args(adapter, args)
        if self._custom_executor is not None:
            return await self._custom_executor(adapter, target, effective_args, timeout_s)

        env_overrides = {
            "KALI_MEM_LIMIT": self.config.heavy_docker_mem_limit if adapter.is_heavy else self.config.docker_mem_limit,
            "KALI_PIDS_LIMIT": str(self.config.docker_pids_limit),
        }
        # Compliance headers (e.g. bounty UA) as overridable defaults; operator overrides win.
        env_overrides.update(self._compliance_env())
        if self._extra_env_overrides:
            env_overrides.update(self._extra_env_overrides)
        if (getattr(adapter, "requires_mission_context", False) or adapter.name in ("autorize_engine", "race_engine")) and self.config.http_replay_enabled:
            # TASK-15/16 integration: the subprocess must route every send through the shared
            # egress/broker/evidence service, never through a direct client.
            env_overrides["REDLOOM_HTTP_REPLAY_ENABLED"] = "1"
            env_overrides["REDLOOM_HTTP_PROGRAM_KEY"] = str(self.config.http_program_key)
            env_overrides["REDLOOM_HTTP_PROGRAM_WRITES"] = "1" if self.config.http_program_writes else "0"
            env_overrides["REDLOOM_HTTP_MISSION_WRITES"] = "1" if self.config.http_mission_writes else "0"
        if self.router is not None:
            role_key = getattr(adapter, "role_key", "orchestrator")
            env_overrides["OPENAI_API_BASE"] = self.router.config.base_url
            env_overrides["OPENAI_API_KEY"] = self.router.config.api_key
            env_overrides["HARNESS_LLM_MODEL"] = self.router.get_model_for_role(role_key)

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

    def _unmet_hard_needs(self, adapter: ToolAdapter, args: list[str]) -> list[str]:
        """Needs that the runtime facts prove false AND that make this exact call provably empty.

        Deliberately narrower than the catalog prose: a wrong skip costs a finding, while wrong
        prose only costs the orchestrator one wasted iteration it can see and learn from.
        """
        facts = self.runtime_facts or {}
        name = getattr(adapter, "name", "") or ""
        rule = SKIP_FACT_RULES.get(name)
        if not facts or rule is None:
            return []
        required, modes = rule
        if modes:
            mode = ""
            for index, token in enumerate(args):
                if str(token) == "--mode" and index + 1 < len(args):
                    mode = str(args[index + 1]).strip().lower()
            if mode not in modes:
                return []
        if not required <= {code for code in required if _fact_is_false(facts.get(code))}:
            return []
        contract = contract_for_tool(
            name, auto_discovered=type(adapter).__name__ == "GenericCliAdapter"
        )
        # Report only codes the contract itself declares as needs, so the skip reason stays
        # truthful about what the tool asked for.
        return sorted(code for code in unmet_needs(contract, facts) if code in required)

    async def execute(
        self,
        mission_id: str,
        step_num: int,
        action: PlannedAction,
    ) -> tuple[StructuredToolResult, str, str | None]:
        """Run the inner 1..3 recovery loop.

        Returns (StructuredToolResult, command_hash, special_status)
        where special_status is None, 'DUPLICATE_TRY', 'SCOPE_BLOCKED', 'TOOL_UNAVAILABLE',
        'WAF_COOLDOWN', 'PRECONDITION_UNMET', or 'DEFERRED_RAM'.
        """
        adapter = self.adapters.get(action.tool)
        current_args = list(action.args)
        last_hash = compute_command_hash(action.tool, action.target, current_args)

        # Decision→execution fidelity: built-in probe adapters whitelist CLI flags, so a
        # decided argument can be dropped silently and the try still exits 0 — the ledger
        # then reads as if the decided intent ran (observed live: the reward probe
        # --escalation-field tier was discarded, spending a step for nothing). The report is
        # only emitted for tries that actually execute, and once per tool+flag, so the
        # reflector/learner stops re-deciding flags the tool cannot honour.
        drop_report: list[str] = []
        probe_drop = getattr(adapter, "dropped_builtin_args", None)
        if callable(probe_drop) and current_args:
            try:
                dropped = [str(d) for d in probe_drop(action.target, current_args)]
            except Exception:
                dropped = []
            drop_report = [d for d in dropped if f"{action.tool}|{d.split('=', 1)[0]}" not in self._dropped_arg_noted]

        # WAF cooldown: after repeated WAF/rate-limit verdicts on the same tool+target,
        # short-circuit instead of spawning a fresh (often browser) process just to be 403'd again.
        waf_key = f"{action.tool}|{action.target}"
        cooldown_left = self._waf_cooldown_until.get(waf_key, 0.0) - time.monotonic() if action.tool not in COOLDOWN_EXEMPT_TOOLS else 0.0
        if self._waf_cooldown_until.get(waf_key, 0.0) and cooldown_left <= 0:
            # Cooldown expired: drop the gate and the per-target stealth pacing for this host.
            self._waf_cooldown_until.pop(waf_key, None)
            self._waf_hits[waf_key] = 0
            self.scope_guard.clear_stealth_rate(action.target)
        if cooldown_left > 0:
            res = StructuredToolResult(
                tool_name=action.tool,
                target=action.target,
                args=current_args,
                exit_code=0,
                duration_s=0.0,
                error_kind="RATE_LIMITED",
                summary_text=(
                    f"Skipped: {action.tool} is in WAF/rate-limit cooldown on {action.target} "
                    f"({int(cooldown_left)}s left); pivot to another layer or wait for the cooldown."
                ),
            )
            res.signals["waf_cooldown_s"] = round(cooldown_left, 1)
            if self.event_logger:
                self.event_logger.info(
                    EventCategory.TOOL,
                    "TOOL_WAF_COOLDOWN_SKIP",
                    f"{action.tool} skipped (WAF cooldown {int(cooldown_left)}s left on {action.target})",
                    mission_id=mission_id,
                    component=action.component,
                )
            return res, last_hash, "WAF_COOLDOWN"

        known_missing = self._unavailable_tools.get(action.tool)
        if known_missing is not None:
            # Binary for this adapter was missing before; skip instead of re-crashing every step.
            res = StructuredToolResult(
                tool_name=action.tool,
                target=action.target,
                args=current_args,
                exit_code=127,
                duration_s=0.0,
                raw_stderr=known_missing,
                error_kind="TOOL_UNAVAILABLE",
                summary_text=f"Skipped: {known_missing}",
            )
            if self.event_logger:
                self.event_logger.info(
                    EventCategory.TOOL,
                    "TOOL_UNAVAILABLE_SKIP",
                    f"{action.tool} skipped (unavailable: {known_missing})",
                    mission_id=mission_id,
                    component=action.component,
                )
            return res, last_hash, "TOOL_UNAVAILABLE"

        unmet = self._unmet_hard_needs(adapter, current_args)
        if unmet:
            # Synthetic fast-skip, same accounting as TOOL_UNAVAILABLE: the mission facts already
            # prove this call can only return NO_SIGNAL, so no process is spawned at all.
            reason = f"precondition unmet: {', '.join(unmet)}"
            res = StructuredToolResult(
                tool_name=action.tool,
                target=action.target,
                args=current_args,
                exit_code=0,
                duration_s=0.0,
                raw_stderr=reason,
                error_kind="PRECONDITION_UNMET",
                summary_text=f"Skipped: {reason} (no process spawned).",
            )
            if self.event_logger:
                self.event_logger.info(
                    EventCategory.TOOL,
                    "PRECONDITION_UNMET_SKIP",
                    f"{action.tool} skipped on {action.target} ({reason})",
                    mission_id=mission_id,
                    component=action.component,
                )
            return res, last_hash, "PRECONDITION_UNMET"

        timeout_s = float(self.config.heavy_timeout_s if adapter.is_heavy else self.config.quick_timeout_s)
        repaired_once = False
        stealth_switched = False
        last_result: StructuredToolResult | None = None
        last_hash = compute_command_hash(action.tool, action.target, current_args)

        for attempt in range(1, (1 if adapter.name in ("http_replay", "poc_sandbox_exec") else self.config.max_retries) + 1):
            effective_args = self._runner_owned_args(adapter, current_args)
            try:
                built_cmd, _built_env = adapter.build_command(
                    action.target,
                    effective_args,
                    tools_root=self.tools_root,
                )
                canonical_args = built_cmd[1:] if len(built_cmd) > 1 else effective_args
            except Exception:
                canonical_args = effective_args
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
            if drop_report:
                redacted_dropped = redact_cli_args(drop_report)
                for d in drop_report:
                    self._dropped_arg_noted.add(f"{action.tool}|{d.split('=', 1)[0]}")
                if self.event_logger:
                    self.event_logger.warning(
                        EventCategory.TOOL,
                        "DECISION_ARGS_DROPPED",
                        f"{action.tool} does not accept {' '.join(redacted_dropped)}; "
                        f"the decided command executed in a weaker form",
                        mission_id=mission_id,
                        component=action.component,
                        details={"dropped": redacted_dropped, "decided_args": safe_args},
                    )
            exit_code, stdout, stderr, timed_out = await self._exec_subprocess(
                adapter, action.target, current_args, timeout_s
            )
            duration_s = max(0.01, time.monotonic() - t0)

            # Missing binary (rc=127 from our FileNotFoundError path or a "command not found"
            # wrapper): register the adapter as unavailable so later steps skip it fast.
            if exit_code == 127 and not stdout and (
                "Binary not found" in stderr or "command not found" in stderr.lower()
            ):
                self._unavailable_tools[action.tool] = f"binary missing: {stderr.strip()[:160]}"
                if self.event_logger:
                    self.event_logger.warning(
                        EventCategory.TOOL,
                        "TOOL_UNAVAILABLE",
                        f"{action.tool} unavailable ({stderr.strip()[:160]}); skipping it for the rest of the run",
                        mission_id=mission_id,
                        component=action.component,
                        remediation_hint=f"Install the required binary (e.g. via the tools installer) or remove {action.tool} from the adapter registry.",
                    )
                return (
                    StructuredToolResult(
                        tool_name=action.tool,
                        target=action.target,
                        args=current_args,
                        exit_code=127,
                        duration_s=duration_s,
                        raw_stderr=stderr,
                        error_kind="TOOL_UNAVAILABLE",
                        summary_text=f"Tool unavailable: {stderr.strip()[:200]}",
                    ),
                    last_hash,
                    "TOOL_UNAVAILABLE",
                )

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

            if parsed.error_kind == "RATE_LIMITED":
                hits = self._waf_hits.get(waf_key, 0) + 1
                self._waf_hits[waf_key] = hits
                if (
                    action.tool not in COOLDOWN_EXEMPT_TOOLS
                    and hits >= WAF_COOLDOWN_AFTER_HITS
                    and self._waf_cooldown_until.get(waf_key, 0.0) <= time.monotonic()
                ):
                    self._waf_cooldown_until[waf_key] = time.monotonic() + WAF_COOLDOWN_SECONDS
                    if self.event_logger:
                        self.event_logger.warning(
                            EventCategory.TOOL,
                            "TOOL_WAF_COOLDOWN",
                            f"{action.tool} blocked by WAF/rate-limit {hits}x since last clean result on {action.target}; cooling down {action.tool} for {int(WAF_COOLDOWN_SECONDS)}s",
                            mission_id=mission_id,
                            component=action.component,
                            remediation_hint="Pivot to static JS bundle analysis (js_reverse) or import a browser session; repeated headless retries will keep hitting the checkpoint.",
                        )
            elif not parsed.error_kind:
                self._waf_hits[waf_key] = 0
                self.scope_guard.clear_stealth_rate(action.target)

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
                # Throttle ONLY this target; login/probe flows against other apps keep full speed.
                self.scope_guard.apply_stealth_rate(action.target, self.config.stealth_rate_limit_rps)
                stealth_args = adapter.to_stealth_args(current_args)
                if self.event_logger:
                    self.event_logger.warning(
                        EventCategory.TOOL,
                        "TOOL_RATE_LIMITED",
                        f"{action.tool} hit WAF/rate-limit on {action.target}; stealth pacing {self.config.stealth_rate_limit_rps} rps for this target only",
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
