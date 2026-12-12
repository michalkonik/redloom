"""Structured, professional Event Log for bounties-hunter.

Records all significant lifecycle events, warnings, errors, and critical failures
across runs in append-only JSONL (`events.jsonl`) with run session tracking so each
new startup can inspect the previous run for crashes, OOM pressure, or LLM faults.
"""

from __future__ import annotations

import json
import threading
import uuid
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from harness.models import utc_now_iso


class EventSeverity(str, Enum):
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


SEVERITY_ORDER: dict[str, int] = {
    "DEBUG": 10,
    "INFO": 20,
    "WARNING": 30,
    "ERROR": 40,
    "CRITICAL": 50,
}


class EventCategory(str, Enum):
    STARTUP = "STARTUP"
    SHUTDOWN = "SHUTDOWN"
    LLM = "LLM"
    RAM = "RAM"
    SCOPE = "SCOPE"
    TOOL = "TOOL"
    ORCHESTRATOR = "ORCHESTRATOR"
    GATE = "GATE"
    VERIFIER = "VERIFIER"
    CHECKPOINT = "CHECKPOINT"
    LEARNING = "LEARNING"
    SERVER = "SERVER"
    CONFIG = "CONFIG"


@dataclass
class EventRecord:
    event_id: str
    run_id: str
    seq: int
    timestamp: str
    severity: str
    category: str
    event_code: str
    message: str
    mission_id: str = ""
    component: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    remediation_hint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "run_id": self.run_id,
            "seq": self.seq,
            "timestamp": self.timestamp,
            "severity": self.severity,
            "category": self.category,
            "event_code": self.event_code,
            "message": self.message,
            "mission_id": self.mission_id,
            "component": self.component,
            "details": self.details,
            "remediation_hint": self.remediation_hint,
        }


class EventLogger:
    """Thread-safe structured JSONL event log with live subscriber callbacks."""

    def __init__(
        self,
        log_path: str | Path,
        *,
        run_id: str | None = None,
    ) -> None:
        self.path = Path(log_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id or f"run-{uuid.uuid4().hex[:12]}"
        self._lock = threading.Lock()
        self._seq = self._load_last_seq()
        self._subscribers: list[Callable[[dict[str, Any]], None]] = []

    def _load_last_seq(self) -> int:
        if not self.path.exists():
            return 0
        last_seq = 0
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    last_seq = max(last_seq, int(data.get("seq", 0)))
                except (json.JSONDecodeError, ValueError, TypeError):
                    continue
        return last_seq

    def subscribe(self, callback: Callable[[dict[str, Any]], None]) -> None:
        with self._lock:
            self._subscribers.append(callback)

    def unsubscribe(self, callback: Callable[[dict[str, Any]], None]) -> None:
        with self._lock:
            self._subscribers = [cb for cb in self._subscribers if cb is not callback]

    def emit(
        self,
        severity: EventSeverity | str,
        category: EventCategory | str,
        event_code: str,
        message: str,
        *,
        mission_id: str = "",
        component: str = "",
        details: dict[str, Any] | None = None,
        remediation_hint: str = "",
    ) -> EventRecord:
        sev = severity.value if isinstance(severity, EventSeverity) else str(severity).upper()
        cat = category.value if isinstance(category, EventCategory) else str(category).upper()
        with self._lock:
            self._seq += 1
            rec = EventRecord(
                event_id=f"evt-{uuid.uuid4().hex[:10]}",
                run_id=self.run_id,
                seq=self._seq,
                timestamp=utc_now_iso(),
                severity=sev,
                category=cat,
                event_code=event_code,
                message=message,
                mission_id=mission_id,
                component=component,
                details=details or {},
                remediation_hint=remediation_hint,
            )
            payload = rec.to_dict()
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(payload, sort_keys=True) + "\n")
            subs = list(self._subscribers)

        for cb in subs:
            try:
                cb(payload)
            except Exception:
                pass
        return rec

    def debug(self, category: EventCategory | str, code: str, msg: str, **kw: Any) -> EventRecord:
        return self.emit(EventSeverity.DEBUG, category, code, msg, **kw)

    def info(self, category: EventCategory | str, code: str, msg: str, **kw: Any) -> EventRecord:
        return self.emit(EventSeverity.INFO, category, code, msg, **kw)

    def warning(self, category: EventCategory | str, code: str, msg: str, **kw: Any) -> EventRecord:
        return self.emit(EventSeverity.WARNING, category, code, msg, **kw)

    def error(self, category: EventCategory | str, code: str, msg: str, **kw: Any) -> EventRecord:
        return self.emit(EventSeverity.ERROR, category, code, msg, **kw)

    def critical(self, category: EventCategory | str, code: str, msg: str, **kw: Any) -> EventRecord:
        return self.emit(EventSeverity.CRITICAL, category, code, msg, **kw)

    def mark_run_started(self, config_snapshot: dict[str, Any] | None = None) -> EventRecord:
        return self.info(
            EventCategory.STARTUP,
            "RUN_STARTED",
            f"Harness run {self.run_id} started",
            component="lifecycle",
            details={"config_snapshot": config_snapshot or {}},
        )

    def mark_run_stopped(self, reason: str = "clean_shutdown") -> EventRecord:
        return self.info(
            EventCategory.SHUTDOWN,
            "RUN_STOPPED",
            f"Harness run {self.run_id} stopped ({reason})",
            component="lifecycle",
            details={"reason": reason},
        )

    def read_events(
        self,
        *,
        run_id: str | None = None,
        mission_id: str | None = None,
        min_severity: str | None = None,
        category: str | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        min_rank = SEVERITY_ORDER.get((min_severity or "").upper(), 0)
        cat_filter = category.upper() if category else None
        results: list[dict[str, Any]] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if run_id and ev.get("run_id") != run_id:
                    continue
                if mission_id and ev.get("mission_id") != mission_id:
                    continue
                if cat_filter and str(ev.get("category", "")).upper() != cat_filter:
                    continue
                if min_rank and SEVERITY_ORDER.get(str(ev.get("severity", "")).upper(), 0) < min_rank:
                    continue
                results.append(ev)
        if limit is not None and limit > 0:
            return results[-limit:]
        return results

    def list_runs(self) -> list[str]:
        """Return ordered unique run_ids observed in events.jsonl."""
        seen: list[str] = []
        seen_set: set[str] = set()
        for ev in self.read_events():
            rid = str(ev.get("run_id", ""))
            if rid and rid not in seen_set:
                seen_set.add(rid)
                seen.append(rid)
        return seen
