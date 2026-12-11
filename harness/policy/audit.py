"""Append-only, hash-chained audit logger (audit.jsonl)."""

from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path
from typing import Any

from harness.models import utc_now_iso


class AuditLogger:
    """Append-only JSONL audit trail with SHA256 chain integrity."""

    def __init__(self, audit_path: str | Path) -> None:
        self.path = Path(audit_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = "0" * 64
        self._load_tail_state()

    def _load_tail_state(self) -> None:
        if not self.path.exists():
            return
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    self._seq = int(entry.get("seq", self._seq))
                    self._prev_hash = str(entry.get("entry_sha256", self._prev_hash))
                except json.JSONDecodeError:
                    continue

    def log(
        self,
        event_type: str,
        decision: str,
        *,
        actor: str = "harness",
        mission_id: str = "",
        tool: str = "",
        target: str = "",
        reason: str = "",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            record = {
                "seq": self._seq,
                "timestamp": utc_now_iso(),
                "event_type": event_type,
                "decision": decision,
                "actor": actor,
                "mission_id": mission_id,
                "tool": tool,
                "target": target,
                "reason": reason,
                "details": details or {},
                "prev_sha256": self._prev_hash,
            }
            canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            entry_hash = hashlib.sha256(canonical).hexdigest()
            record["entry_sha256"] = entry_hash
            self._prev_hash = entry_hash

            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True) + "\n")
            return record

    def read_all(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        entries: list[dict[str, Any]] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    entries.append(json.loads(line))
        return entries

    def verify_chain(self) -> bool:
        """Deterministically verify that audit.jsonl has not been tampered with."""
        prev = "0" * 64
        for entry in self.read_all():
            recorded_hash = entry.get("entry_sha256")
            if entry.get("prev_sha256") != prev:
                return False
            check = {k: v for k, v in entry.items() if k != "entry_sha256"}
            canonical = json.dumps(check, sort_keys=True, separators=(",", ":")).encode("utf-8")
            if hashlib.sha256(canonical).hexdigest() != recorded_hash:
                return False
            prev = str(recorded_hash)
        return True
