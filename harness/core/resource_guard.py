"""Host RAM & OOM Watchdog (ResourceGuard) for safe multi-hour local LLM + tool execution.

Enforces four watermarks (GREEN / YELLOW / ORANGE / RED) so the Linux OOM-killer
never terminates llama-swap or destabilizes the host.
"""

from __future__ import annotations

import asyncio
import gc
import os
import signal
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

import psutil

from harness.config import ResourceGuardConfig
from harness.core.event_log import EventCategory, EventLogger
from harness.models import ResourceState, utc_now_iso


HEAVY_SUBHARNESS_TOOLS: frozenset[str] = frozenset(
    {"strix", "strixctl", "shannon", "shannonctl", "hashcat", "emba", "john", "nuclei_full"}
)


@dataclass
class MemorySnapshot:
    total_gb: float
    available_gb: float
    used_pct: float
    state: ResourceState
    timestamp: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_gb": round(self.total_gb, 2),
            "available_gb": round(self.available_gb, 2),
            "used_pct": round(self.used_pct, 1),
            "state": self.state.value,
            "timestamp": self.timestamp,
        }


@dataclass
class TrackedChild:
    child_id: str
    tool_name: str
    pid: int | None = None
    container_id: str | None = None
    estimated_rss_mb: float = 0.0


def default_memory_reader() -> tuple[float, float, float]:
    """Read host RAM via psutil (reads /proc/meminfo on Linux). Returns (total_gb, avail_gb, used_pct)."""
    vm = psutil.virtual_memory()
    gib = 1024.0 ** 3
    total_gb = vm.total / gib
    available_gb = vm.available / gib
    used_pct = float(vm.percent)
    return total_gb, available_gb, used_pct


class ResourceGuard:
    """Monitors host RAM and enforces GREEN / YELLOW / ORANGE / RED protection."""

    def __init__(
        self,
        config: ResourceGuardConfig,
        *,
        memory_reader: Callable[[], tuple[float, float, float]] = default_memory_reader,
        on_compact_session: Callable[[float], Awaitable[None] | None] | None = None,
        on_single_model_mode: Callable[[bool], None] | None = None,
        on_emergency_pause: Callable[[MemorySnapshot, str], Awaitable[None] | None] | None = None,
        on_alert: Callable[[str, dict[str, Any]], Awaitable[None] | None] | None = None,
        process_terminator: Callable[[TrackedChild, float], Awaitable[bool]] | None = None,
        event_logger: EventLogger | None = None,
    ) -> None:
        self.config = config
        self._memory_reader = memory_reader
        self._on_compact_session = on_compact_session
        self._on_single_model_mode = on_single_model_mode
        self._on_emergency_pause = on_emergency_pause
        self._on_alert = on_alert
        self._process_terminator = process_terminator or self._default_terminate_child
        self._event_logger = event_logger

        self._children: dict[str, TrackedChild] = {}
        self._last_snapshot: MemorySnapshot | None = None
        self._actions_taken: list[dict[str, Any]] = []
        self._task: asyncio.Task[None] | None = None
        self._running = False
        self._single_model_locked_until: float = 0.0
        self._single_model_active: bool = False
        self._last_alert_state: ResourceState | None = None
        self._last_alert_mono: float = 0.0
        self._alert_cooldown_s: float = 120.0

    @property
    def last_snapshot(self) -> MemorySnapshot:
        if self._last_snapshot is None:
            return self.sample_memory()
        return self._last_snapshot

    @property
    def actions_taken(self) -> list[dict[str, Any]]:
        return list(self._actions_taken)

    def classify(self, available_gb: float, used_pct: float) -> ResourceState:
        cfg = self.config
        if available_gb < cfg.orange_min_available_gb or used_pct >= cfg.red_used_pct:
            return ResourceState.RED
        if available_gb < cfg.yellow_min_available_gb or used_pct >= cfg.orange_used_pct:
            return ResourceState.ORANGE
        if available_gb < cfg.green_min_available_gb or used_pct >= cfg.yellow_used_pct:
            return ResourceState.YELLOW
        return ResourceState.GREEN

    def sample_memory(self) -> MemorySnapshot:
        total_gb, available_gb, used_pct = self._memory_reader()
        state = self.classify(available_gb, used_pct)
        snap = MemorySnapshot(
            total_gb=total_gb,
            available_gb=available_gb,
            used_pct=used_pct,
            state=state,
        )
        self._last_snapshot = snap
        return snap

    def register_child(
        self,
        child_id: str,
        tool_name: str,
        *,
        pid: int | None = None,
        container_id: str | None = None,
        estimated_rss_mb: float = 0.0,
    ) -> None:
        self._children[child_id] = TrackedChild(
            child_id=child_id,
            tool_name=tool_name,
            pid=pid,
            container_id=container_id,
            estimated_rss_mb=estimated_rss_mb,
        )

    def unregister_child(self, child_id: str) -> None:
        self._children.pop(child_id, None)

    def max_concurrency(self, snapshot: MemorySnapshot | None = None) -> int:
        snap = snapshot or self.last_snapshot
        if snap.state == ResourceState.GREEN:
            return self.config.green_max_concurrency
        if snap.state in (ResourceState.YELLOW, ResourceState.ORANGE):
            return self.config.yellow_max_concurrency
        return 0

    def can_launch_tool(self, tool_name: str, snapshot: MemorySnapshot | None = None) -> tuple[bool, str]:
        snap = snapshot or self.sample_memory()
        tool_low = tool_name.strip().lower()
        if snap.state == ResourceState.RED:
            return False, f"ResourceGuard RED ({snap.available_gb:.1f} GB free): all tool launches paused"
        if snap.state == ResourceState.ORANGE and tool_low in HEAVY_SUBHARNESS_TOOLS:
            return (
                False,
                f"ResourceGuard ORANGE ({snap.available_gb:.1f} GB free): heavy tool '{tool_low}' deferred",
            )
        if len(self._children) >= self.max_concurrency(snap):
            return (
                False,
                f"ResourceGuard {snap.state.value}: concurrency limit ({self.max_concurrency(snap)}) reached",
            )
        return True, "OK"

    def _child_rss_mb(self, child: TrackedChild) -> float:
        if child.pid is not None:
            try:
                proc = psutil.Process(child.pid)
                return proc.memory_info().rss / (1024.0 * 1024.0)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return child.estimated_rss_mb

    def _heaviest_child(self) -> TrackedChild | None:
        if not self._children:
            return None
        return max(self._children.values(), key=self._child_rss_mb)

    async def _maybe_await(self, fn: Callable[..., Any] | None, *args: Any) -> None:
        if fn is None:
            return
        res = fn(*args)
        if asyncio.iscoroutine(res) or isinstance(res, Awaitable):
            await res

    @staticmethod
    async def _default_terminate_child(child: TrackedChild, grace_s: float) -> bool:
        """Gracefully SIGTERM -> SIGKILL a child process or Docker container."""
        terminated = False
        if child.container_id:
            try:
                subprocess.run(
                    ["docker", "stop", "-t", str(int(max(1, grace_s))), child.container_id],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=grace_s + 5,
                    check=False,
                )
                terminated = True
            except (FileNotFoundError, subprocess.SubprocessError):
                pass
        if child.pid is not None:
            try:
                os.kill(child.pid, signal.SIGTERM)
                deadline = asyncio.get_running_loop().time() + grace_s
                while asyncio.get_running_loop().time() < deadline:
                    if not psutil.pid_exists(child.pid):
                        return True
                    await asyncio.sleep(0.2)
                os.kill(child.pid, signal.SIGKILL)
                terminated = True
            except ProcessLookupError:
                terminated = True
            except PermissionError:
                pass
        return terminated

    def _should_emit_alert(self, state: ResourceState, *, force: bool = False) -> bool:
        now = time.monotonic()
        if force or state != self._last_alert_state or (now - self._last_alert_mono) >= self._alert_cooldown_s:
            self._last_alert_state = state
            self._last_alert_mono = now
            return True
        return False

    async def check_and_enforce(self) -> MemorySnapshot:
        """Sample host RAM and execute watermark-appropriate protection actions."""
        snap = self.sample_memory()

        if snap.state == ResourceState.GREEN:
            self._last_alert_state = ResourceState.GREEN
            # Hysteresis + cooldown: prevent rapid single-model flip-flop after ORANGE/RED pressure
            recovery_floor = self.config.green_min_available_gb + self.config.recovery_hysteresis_gb
            if self._single_model_active:
                if (
                    time.monotonic() >= self._single_model_locked_until
                    and snap.available_gb >= recovery_floor
                ):
                    self._single_model_active = False
                    if self._on_single_model_mode:
                        self._on_single_model_mode(False)
            elif self._on_single_model_mode:
                self._on_single_model_mode(False)
            return snap

        if snap.state == ResourceState.YELLOW:
            self._actions_taken.append(
                {"state": "YELLOW", "action": "proactive_compact_and_throttle", "available_gb": snap.available_gb}
            )
            emit = self._should_emit_alert(ResourceState.YELLOW)
            if emit and self._event_logger:
                self._event_logger.warning(
                    EventCategory.RAM,
                    "RAM_YELLOW_PRESSURE",
                    f"Soft RAM pressure ({snap.available_gb:.1f} GB free, {snap.used_pct:.1f}% used): compacting session to <=30% and throttling concurrency to 1",
                    component="resource_guard",
                    details=snap.to_dict(),
                )
            await self._maybe_await(self._on_compact_session, 0.30)
            if emit:
                await self._maybe_await(
                    self._on_alert,
                    "YELLOW",
                    {"message": "Soft RAM pressure: compacted session to <=30% window and throttled concurrency to 1.", "memory": snap.to_dict()},
                )
            return snap

        if snap.state == ResourceState.ORANGE:
            self._actions_taken.append(
                {"state": "ORANGE", "action": "full_compact_gc_single_model", "available_gb": snap.available_gb}
            )
            emit = self._should_emit_alert(ResourceState.ORANGE)
            if emit and self._event_logger:
                self._event_logger.error(
                    EventCategory.RAM,
                    "RAM_ORANGE_PRESSURE",
                    f"High RAM pressure ({snap.available_gb:.1f} GB free, {snap.used_pct:.1f}% used): forcing single-model mode, GC, and pausing heavy sub-harnesses",
                    component="resource_guard",
                    details=snap.to_dict(),
                    remediation_hint="Consider lowering concurrency or disabling parallel utility model.",
                )
            await self._maybe_await(self._on_compact_session, 0.25)
            gc.collect()
            self._single_model_active = True
            self._single_model_locked_until = time.monotonic() + self.config.recovery_cooldown_s
            if self._on_single_model_mode:
                self._on_single_model_mode(True)
            if emit:
                await self._maybe_await(
                    self._on_alert,
                    "ORANGE",
                    {
                        "message": "High RAM pressure: switched to single-model mode (primary uncensored), paused heavy sub-harnesses, ran GC.",
                        "memory": snap.to_dict(),
                    },
                )
            return snap

        # RED — Emergency OOM Guard
        self._single_model_active = True
        self._single_model_locked_until = time.monotonic() + self.config.recovery_cooldown_s
        if self._on_single_model_mode:
            self._on_single_model_mode(True)
        await self._maybe_await(self._on_compact_session, 0.20)
        gc.collect()

        killed_info = "none"
        heaviest = self._heaviest_child()
        if heaviest is not None:
            await self._process_terminator(heaviest, self.config.sigterm_grace_s)
            self.unregister_child(heaviest.child_id)
            killed_info = f"{heaviest.tool_name} ({heaviest.child_id})"
            if self._event_logger:
                self._event_logger.critical(
                    EventCategory.RAM,
                    "RAM_CHILD_TERMINATED",
                    f"Terminated heaviest child tool '{killed_info}' to protect llama-swap and host from OOM",
                    component="resource_guard",
                    details={"killed_child": killed_info, **snap.to_dict()},
                )

        has_active_work = killed_info != "none" or self._on_emergency_pause is not None
        emit = self._should_emit_alert(ResourceState.RED, force=(killed_info != "none"))

        if emit and self._event_logger:
            if has_active_work:
                self._event_logger.critical(
                    EventCategory.RAM,
                    "RAM_RED_OOM_PAUSE",
                    f"Emergency OOM guard triggered ({snap.available_gb:.1f} GB free, {snap.used_pct:.1f}% used); pausing mission cleanly",
                    component="resource_guard",
                    details={"killed_child": killed_info, **snap.to_dict()},
                    remediation_hint="Raise resource_guard watermarks, reduce docker_mem_limit, or disable parallel gemma model.",
                )
            else:
                self._event_logger.warning(
                    EventCategory.RAM,
                    "RAM_RED_EXTERNAL_PRESSURE",
                    f"Host RAM temporarily low ({snap.available_gb:.1f} GB free, {snap.used_pct:.1f}% used) from external workload; new tool launches paused until RAM recovers",
                    component="resource_guard",
                    details={"killed_child": killed_info, **snap.to_dict()},
                )

        self._actions_taken.append(
            {
                "state": "RED",
                "action": "emergency_checkpoint_kill_heaviest_pause" if has_active_work else "external_pressure_defer_tools",
                "killed_child": killed_info,
                "available_gb": snap.available_gb,
            }
        )
        if has_active_work:
            await self._maybe_await(self._on_emergency_pause, snap, killed_info)
        if emit:
            await self._maybe_await(
                self._on_alert,
                "RED",
                {
                    "message": (
                        f"Emergency OOM guard triggered ({snap.available_gb:.1f} GB free). Terminated child: {killed_info}. Mission paused (PAUSED_LOW_RAM)."
                        if has_active_work
                        else f"Host RAM temporarily low ({snap.available_gb:.1f} GB free); deferring new tool launches until RAM recovers."
                    ),
                    "memory": snap.to_dict(),
                    "killed_child": killed_info,
                },
            )
        return snap

    async def start_background_loop(self) -> None:
        if self._running:
            return
        self._running = True

        async def _loop() -> None:
            while self._running:
                try:
                    await self.check_and_enforce()
                except Exception:
                    pass
                await asyncio.sleep(self.config.poll_interval_s)

        self._task = asyncio.create_task(_loop())

    async def stop_background_loop(self) -> None:
        self._running = False
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
