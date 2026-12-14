"""Structured, professional Event Log for redloom.

Records all significant lifecycle events, warnings, errors, and critical failures
across runs in JSONL (`events.jsonl`) with run session tracking so each
new startup can inspect the previous run for crashes, OOM pressure, or LLM faults.

Log levels (config `logging.level`): INFO for normal runs; DEBUG for development,
tuning and troubleshooting. Records below the configured minimum severity are
dropped at write time (not written, not fanned out to UI subscribers). LLM decisions
use `decision()`: a concise INFO summary record is ALWAYS written, and a detailed
DEBUG record is written additionally when DEBUG is enabled, so decision mining works
at both levels.
"""

from __future__ import annotations

import fcntl
import json
import logging
import os
import sys
import tempfile
import threading
import uuid
from contextlib import contextmanager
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

_PY_LOG_LEVELS: dict[str, int] = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}


def normalize_log_level(level: str) -> str:
    lvl = str(level).strip().upper()
    if lvl not in SEVERITY_ORDER:
        raise ValueError(f"Unknown log level '{level}'. Must be one of {sorted(SEVERITY_ORDER)}")
    return lvl


def configure_console_logging(level: str) -> None:
    """Attach a stderr StreamHandler to the 'redloom' logger (idempotent)."""
    logger = logging.getLogger("redloom")
    logger.setLevel(_PY_LOG_LEVELS[normalize_log_level(level)])
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-8s %(message)s", "%H:%M:%S"))
        logger.addHandler(handler)
    logger.propagate = False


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
    BENCHMARK = "BENCHMARK"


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
    """Thread-safe structured JSONL event log with live subscriber callbacks.

    `min_level` (from config `logging.level`, DEBUG or INFO) filters records at write
    time: anything below it is neither written to events.jsonl nor fanned out to UI
    subscribers. When `console` is True each kept record is also mirrored to the
    'redloom' Python logger so an operator tailing the terminal sees the same stream.
    """

    def __init__(
        self,
        log_path: str | Path,
        *,
        run_id: str | None = None,
        min_level: str = "INFO",
        console: bool = False,
        detail_max_chars: int = 4000,
    ) -> None:
        self.path = Path(log_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._file_lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        self.run_id = run_id or f"run-{uuid.uuid4().hex[:12]}"
        self.min_level = normalize_log_level(min_level)
        self.console = console
        self.detail_max_chars = max(200, int(detail_max_chars))
        self._lock = threading.Lock()
        self._seq = self._load_last_seq()
        self._subscribers: list[Callable[[dict[str, Any]], None]] = []
        self._dropped_below_level = 0

    @property
    def is_debug(self) -> bool:
        """True when DEBUG records are being written (level <= DEBUG)."""
        return SEVERITY_ORDER[self.min_level] <= SEVERITY_ORDER["DEBUG"]

    def clip(self, value: str) -> str:
        """Truncate a long string for log details, keeping a visible truncation marker."""
        if len(value) <= self.detail_max_chars:
            return value
        return value[: self.detail_max_chars] + f"...[truncated {len(value) - self.detail_max_chars} chars]"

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
        if SEVERITY_ORDER.get(sev, 0) < SEVERITY_ORDER[self.min_level]:
            # Write-time level filter: below-threshold records are dropped entirely.
            with self._lock:
                self._dropped_below_level += 1
            return EventRecord(
                event_id="evt-dropped",
                run_id=self.run_id,
                seq=0,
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
            with self._lock_file(), self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(payload, sort_keys=True) + "\n")
            subs = list(self._subscribers)

        for cb in subs:
            try:
                cb(payload)
            except Exception:
                pass
        if self.console:
            logging.getLogger("redloom").log(_PY_LOG_LEVELS.get(sev, logging.INFO), "[%s/%s] %s", cat, event_code, message)
        return rec

    @contextmanager
    def _lock_file(self):
        # A separate lock file keeps the lock valid when the log is replaced.
        with self._file_lock_path.open("a") as lock_file:
            fcntl.flock(lock_file, fcntl.LOCK_EX)
            yield

    def remove_mission_events(self, mission_id: str) -> None:
        if not mission_id:
            raise ValueError("A mission ID is required")
        with self._lock, self._lock_file():
            if not self.path.exists():
                return
            with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False) as output:
                pending = Path(output.name)
                try:
                    with self.path.open("rb") as source:
                        os.fchmod(output.fileno(), self.path.stat().st_mode & 0o777)
                        for line in source:
                            try:
                                record = json.loads(line)
                            except (ValueError, UnicodeError):
                                record = None
                            if not isinstance(record, dict) or record.get("mission_id") != mission_id:
                                output.write(line)
                    output.flush()
                    os.fsync(output.fileno())
                    os.replace(pending, self.path)
                finally:
                    pending.unlink(missing_ok=True)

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

    def decision(
        self,
        category: EventCategory | str,
        code: str,
        summary: str,
        *,
        concise: dict[str, Any],
        detailed: dict[str, Any] | None = None,
        mission_id: str = "",
        component: str = "",
    ) -> EventRecord:
        """Log one model/agent decision at BOTH levels (owner requirement).

        Always writes a concise INFO record (survives in normal runs; mineable offline).
        When DEBUG is enabled, additionally writes a paired record with the same
        event_code at DEBUG severity carrying the full detail payload (prompt, raw
        output, reasoning, parsed JSON), each string clipped to detail_max_chars.
        Returns the INFO record.
        """
        info_rec = self.info(
            category, code, summary,
            mission_id=mission_id, component=component, details=concise,
        )
        if self.is_debug and detailed:
            self.debug(
                category, code, f"[detail] {summary}",
                mission_id=mission_id, component=component,
                details=self._clip_details(detailed),
            )
        return info_rec

    def _clip_details(self, details: dict[str, Any]) -> dict[str, Any]:
        clipped: dict[str, Any] = {}
        for k, v in details.items():
            if isinstance(v, str):
                clipped[k] = self.clip(v)
            elif isinstance(v, dict):
                clipped[k] = self._clip_details(v)
            elif isinstance(v, list):
                clipped[k] = [
                    self.clip(x) if isinstance(x, str) else (self._clip_details(x) if isinstance(x, dict) else x)
                    for x in v
                ]
            else:
                clipped[k] = v
        return clipped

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
