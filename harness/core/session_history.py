"""Read and remove mission archives from previous server runs."""

import json
import re
import shutil
import sqlite3
from pathlib import Path

from harness.core.event_log import EventLogger
from harness.core.memory import MissionStore

MISSION_ID = re.compile(r"m-[0-9a-f]{8}")
LEGACY_BOUNTY = re.compile(r"^Phase 0a Intake complete for .*?: bounty `(BP-\d+)`")
REMOVAL_PREFIX = ".removing-"


class SessionHistory:
    def __init__(self, missions_dir: Path, event_logger: EventLogger) -> None:
        self.missions_dir = missions_dir
        self.event_logger = event_logger

    def _read(self, mission_id: str, *, transcript: bool = False) -> dict:
        if not MISSION_ID.fullmatch(mission_id):
            raise FileNotFoundError(mission_id)
        directory = self.missions_dir / mission_id
        db = directory / "mission.db"
        if directory.is_symlink() or db.is_symlink() or not db.is_file():
            raise FileNotFoundError(mission_id)
        store = MissionStore(directory, read_only=True)
        row = store.get_mission(mission_id)
        if row is None:
            raise FileNotFoundError(mission_id)

        config = json.loads(row["config_json"] or "{}")
        # Older missions only recorded the program ID in the intake chat message.
        bounty_id = config.get("bounty_id")
        messages = store.list_chat_messages(mission_id, limit=None) if transcript or bounty_id is None else []
        if bounty_id is None:
            for message in messages:
                match = LEGACY_BOUNTY.match(message["content"]) if message["role"] == "system" else None
                if match:
                    bounty_id = match[1]
                    break
        result = {
            "mission_id": mission_id,
            "bounty_id": bounty_id or "",
            "started_at": row["started_at"],
            "status": row["status"],
        }
        if transcript:
            result["chat_messages"] = [
                {key: message[key] for key in ("role", "content", "created_at")} for message in messages
            ]
        return result

    def list(self, live_ids: set[str]) -> list[dict]:
        sessions = []
        for directory in self.missions_dir.iterdir():
            if directory.is_symlink() or not directory.is_dir():
                continue
            mission_id = directory.name.removeprefix(REMOVAL_PREFIX)
            if mission_id in live_ids or not MISSION_ID.fullmatch(mission_id):
                continue
            if directory.name.startswith(REMOVAL_PREFIX):
                sessions.append({"mission_id": mission_id, "removal_pending": True})
                continue
            try:
                sessions.append(self._read(mission_id))
            except (FileNotFoundError, sqlite3.Error):
                continue
        return sorted(sessions, key=lambda session: session.get("started_at", ""), reverse=True)

    def transcript(self, mission_id: str) -> dict:
        return self._read(mission_id, transcript=True)

    def remove(self, mission_id: str) -> None:
        if not MISSION_ID.fullmatch(mission_id):
            raise FileNotFoundError(mission_id)
        pending = self.missions_dir / (REMOVAL_PREFIX + mission_id)
        if pending.is_symlink():
            raise FileNotFoundError(mission_id)
        if not pending.is_dir():
            self._read(mission_id)
            (self.missions_dir / mission_id).rename(pending)
        # Keep the renamed directory available for retry if either cleanup step fails.
        self.event_logger.remove_mission_events(mission_id)
        shutil.rmtree(pending)
