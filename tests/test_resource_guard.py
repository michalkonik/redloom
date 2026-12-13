"""Simulated RAM pressure tests for ResourceGuard (GREEN / YELLOW / ORANGE / RED)."""

from __future__ import annotations

import pytest

from harness.config import ResourceGuardConfig
from harness.core.resource_guard import ResourceGuard, TrackedChild
from harness.models import ResourceState


@pytest.mark.asyncio
async def test_resource_guard_transitions_green_yellow_orange_red() -> None:
    # Mutable simulated memory reading: (total_gb, available_gb, used_pct)
    mem_state = {"val": (63.0, 24.0, 62.0)}
    compactions: list[float] = []
    single_model_flags: list[bool] = []
    paused_events: list[tuple[str, str]] = []
    killed_children: list[str] = []
    alerts: list[str] = []

    async def fake_terminator(child: TrackedChild, grace_s: float) -> bool:
        killed_children.append(f"{child.child_id}:{child.tool_name}")
        return True

    guard = ResourceGuard(
        ResourceGuardConfig(),
        memory_reader=lambda: mem_state["val"],
        on_compact_session=lambda ratio: compactions.append(ratio),
        on_single_model_mode=lambda enabled: single_model_flags.append(enabled),
        on_emergency_pause=lambda snap, killed: paused_events.append((snap.state.value, killed)),
        on_alert=lambda level, payload: alerts.append(level),
        process_terminator=fake_terminator,
    )

    # 1. GREEN (>= 4 GB available, < 94% used)
    snap = await guard.check_and_enforce()
    assert snap.state == ResourceState.GREEN
    assert guard.max_concurrency(snap) == 3
    assert guard.can_launch_tool("strix", snap)[0] is True
    assert single_model_flags[-1] is False

    # 2. YELLOW (< 4 GB available or >= 94% used)
    mem_state["val"] = (128.0, 3.2, 95.0)
    snap = await guard.check_and_enforce()
    assert snap.state == ResourceState.YELLOW
    assert guard.max_concurrency(snap) == 1
    assert compactions[-1] == 0.30
    assert alerts[-1] == "YELLOW"

    # 3. ORANGE (< 2 GB available or >= 97% used)
    mem_state["val"] = (128.0, 1.5, 97.5)
    snap = await guard.check_and_enforce()
    assert snap.state == ResourceState.ORANGE
    assert single_model_flags[-1] is True
    assert guard.can_launch_tool("strix", snap)[0] is False
    assert guard.can_launch_tool("shannon", snap)[0] is False
    assert guard.can_launch_tool("nmap", snap)[0] is True
    assert alerts[-1] == "ORANGE"

    # 4. RED (< 0.45 GB available or >= 99.4% used) -> kills heaviest child & pauses cleanly
    guard.register_child("c1", "nmap", estimated_rss_mb=180.0)
    guard.register_child("c2", "strix", container_id="ctr-strix-1", estimated_rss_mb=3200.0)
    mem_state["val"] = (128.0, 0.3, 99.6)
    snap = await guard.check_and_enforce()
    assert snap.state == ResourceState.RED
    assert killed_children == ["c2:strix"]
    assert paused_events and paused_events[-1][0] == "RED"
    assert "strix" in paused_events[-1][1]
    assert guard.can_launch_tool("nmap", snap)[0] is False
    assert alerts[-1] == "RED"


@pytest.mark.asyncio
async def test_resource_guard_debounces_repeated_red_alerts_and_avoids_idle_critical_spam(tmp_path) -> None:
    from harness.core.event_log import EventLogger

    ev_log = EventLogger(tmp_path / "events.jsonl")
    alerts: list[str] = []
    # Idle server (no active mission / no on_emergency_pause, no tracked children)
    guard = ResourceGuard(
        ResourceGuardConfig(),
        memory_reader=lambda: (128.0, 0.3, 99.6),
        on_alert=lambda level, payload: alerts.append(level),
        event_logger=ev_log,
    )

    # Simulate 5 consecutive 5-second polls while RAM stays RED
    for _ in range(5):
        await guard.check_and_enforce()

    # Must alert only ONCE (state transition), not 5 times!
    assert alerts == ["RED"]
    events = ev_log.read_events(limit=20)
    assert len(events) == 1
    # Idle external RAM pressure logs WARNING (not false CRITICAL "pausing mission")
    assert events[0]["severity"] == "WARNING"
    assert events[0]["event_code"] == "RAM_RED_EXTERNAL_PRESSURE"
