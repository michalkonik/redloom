"""SQLite persistence (mission.db + playbook_memory.db) and Context RAM compiler."""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from harness.config import REPO_ROOT
from harness.core.redaction import redact_cli_args, redact_secrets_in_text
from harness.models import utc_now_iso


IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}(?:/\d{1,3})?\b")
URL_RE = re.compile(r"https?://[^\s]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")


def anonymize_text(text: str) -> str:
    """Strip IPs, URLs, and email addresses before persisting cross-mission priors."""
    cleaned = URL_RE.sub("<URL>", text)
    cleaned = IPV4_RE.sub("<IP>", cleaned)
    cleaned = IPV6_RE.sub("<IP6>", cleaned)
    cleaned = EMAIL_RE.sub("<EMAIL>", cleaned)
    return cleaned.strip()


def estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


class MissionStore:
    """SQLite state store for a single mission (`mission.db`) plus `tries.jsonl`."""

    def __init__(self, mission_dir: str | Path, *, read_only: bool = False) -> None:
        self.mission_dir = Path(mission_dir)
        self.db_path = self.mission_dir / "mission.db"
        self.tries_jsonl_path = self.mission_dir / "tries.jsonl"
        self.read_only = read_only
        if not read_only:
            self.mission_dir.mkdir(parents=True, exist_ok=True)
            self._init_db()

    def _connect(self) -> sqlite3.Connection:
        if self.read_only:
            conn = sqlite3.connect(self.db_path.resolve().as_uri() + "?mode=ro", uri=True, timeout=30.0)
        else:
            conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_db(self) -> None:
        schema_sql = (REPO_ROOT / "schemas" / "mission.sql").read_text(encoding="utf-8")
        with self._connect() as conn:
            conn.executescript(schema_sql)
            # Additive TASK-15 migration. Old addon inserts retain legacy fidelity.
            traffic_cols = {r[1] for r in conn.execute("PRAGMA table_info(captured_traffic)")}
            for name, declaration in {
                "source": "TEXT NOT NULL DEFAULT 'proxy_capture'",
                "run_id": "TEXT", "replay_id": "TEXT", "correlation_id": "TEXT",
                "request_fidelity": "TEXT NOT NULL DEFAULT 'legacy'",
                "response_hash": "TEXT", "hash_scope": "TEXT NOT NULL DEFAULT 'unknown'",
            }.items():
                if name not in traffic_cols:
                    conn.execute(f"ALTER TABLE captured_traffic ADD COLUMN {name} {declaration}")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_traffic_replay ON captured_traffic(mission_id, replay_id)")
            # Migration: technique-tier column for deep iterative loop hypotheses (safe on re-run).
            cols = {r[1] for r in conn.execute("PRAGMA table_info(hypotheses)").fetchall()}
            if "tier" not in cols:
                conn.execute("ALTER TABLE hypotheses ADD COLUMN tier INTEGER NOT NULL DEFAULT 1")

    # --- TASK-15 immutable experiment history ---
    def get_captured_traffic(self, mission_id: str, traffic_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM captured_traffic WHERE mission_id=? AND id=?", (mission_id, traffic_id)).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["request_headers"] = json.loads(result.get("request_headers_json") or "{}")
        result["response_headers"] = json.loads(result.get("response_headers_json") or "{}")
        return result

    def save_http_replay(self, mission_id: str, replay_id: str, payload: dict[str, Any], capture: dict[str, Any] | None = None) -> None:
        with self._connect() as conn:
            if capture:
                cur = conn.execute("""INSERT INTO captured_traffic
                    (mission_id, account_label, timestamp, protocol, method, url, normalized_path,
                     request_headers_json, request_body, response_status, response_headers_json,
                     response_body_excerpt, source, run_id, replay_id, correlation_id, request_fidelity, response_hash, hash_scope)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (mission_id, capture['account'], utc_now_iso(), capture['protocol'], capture['method'], capture['url'],
                     capture['path'], json.dumps(capture['headers']), capture['body'], payload['status'],
                     json.dumps(payload['headers']), payload['body'], capture['source'], capture.get('run_id'), replay_id,
                     replay_id, 'redacted', payload['body_hash'], payload['hash_scope']))
                payload['capture_id'] = int(cur.lastrowid)
            conn.execute("INSERT INTO http_replays (id, mission_id, traffic_id, baseline_id, created_at, payload_json) VALUES (?, ?, ?, ?, ?, ?)",
                         (replay_id, mission_id, payload.get('traffic_id'), payload.get('baseline_replay_id'), utc_now_iso(), json.dumps(payload)))

    def get_http_replay(self, mission_id: str, replay_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT payload_json FROM http_replays WHERE mission_id=? AND id=?", (mission_id, replay_id)).fetchone()
        return json.loads(row[0]) if row else None

    def list_http_replays(self, mission_id: str, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT payload_json FROM http_replays WHERE mission_id=? ORDER BY created_at DESC LIMIT ?", (mission_id, min(max(limit, 1), 500))).fetchall()
        return [json.loads(row[0]) for row in rows]

    def save_poc_run(self, mission_id: str, run_id: str, payload: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute("INSERT INTO poc_runs VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET payload_json=excluded.payload_json",
                         (run_id, mission_id, utc_now_iso(), json.dumps(payload)))

    def get_poc_run(self, mission_id: str, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT payload_json FROM poc_runs WHERE mission_id=? AND id=?", (mission_id, run_id)).fetchone()
        return json.loads(row[0]) if row else None

    # --- Missions ---
    def create_mission(
        self,
        *,
        mission_id: str,
        prompt: str,
        target: str,
        command_type: str = "freeform",
        autonomy_mode: str = "semi-autonomous",
        max_hours: float = 0.0,
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO missions (id, prompt, target, command_type, autonomy_mode, status, started_at, updated_at, max_hours, config_json)
                VALUES (?, ?, ?, ?, ?, 'INTAKE', ?, ?, ?, ?)
                """,
                (
                    mission_id,
                    prompt,
                    target,
                    command_type,
                    autonomy_mode,
                    now,
                    now,
                    max_hours,
                    json.dumps(config or {}),
                ),
            )
        return self.get_mission(mission_id) or {}

    def get_mission(self, mission_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM missions WHERE id = ?", (mission_id,)).fetchone()
            return dict(row) if row else None

    def update_mission(
        self,
        mission_id: str,
        *,
        status: str | None = None,
        autonomy_mode: str | None = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        updates = ["updated_at = ?"]
        params: list[Any] = [utc_now_iso()]
        if status is not None:
            updates.append("status = ?")
            params.append(status)
        if autonomy_mode is not None:
            updates.append("autonomy_mode = ?")
            params.append(autonomy_mode)
        if config is not None:
            updates.append("config_json = ?")
            params.append(json.dumps(config))
        params.append(mission_id)
        with self._connect() as conn:
            conn.execute(f"UPDATE missions SET {', '.join(updates)} WHERE id = ?", params)

    # --- Chat Messages ---
    def add_chat_message(
        self,
        mission_id: str,
        role: str,
        content: str,
        metadata: dict[str, Any] | None = None,
    ) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO chat_messages (mission_id, role, content, metadata_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (mission_id, role, content, json.dumps(metadata or {}), utc_now_iso()),
            )
            return int(cur.lastrowid)

    def list_chat_messages(self, mission_id: str, limit: int | None = 200) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM chat_messages WHERE mission_id = ? ORDER BY id DESC LIMIT ?",
                (mission_id, -1 if limit is None else limit),
            ).fetchall()
            return [dict(r) for r in reversed(rows)]

    # --- Assets ---
    def upsert_asset(
        self,
        mission_id: str,
        *,
        asset_type: str,
        identifier: str,
        ip_v4: str = "",
        ip_v6: str = "",
        ports: list[Any] | None = None,
        tech_stack: list[str] | None = None,
    ) -> bool:
        """Insert or update an asset. Returns True if newly discovered."""
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM assets WHERE mission_id = ? AND type = ? AND identifier = ?",
                (mission_id, asset_type, identifier),
            ).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO assets (mission_id, type, identifier, ip_v4, ip_v6, ports_json, tech_stack_json, discovered_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        mission_id,
                        asset_type,
                        identifier,
                        ip_v4,
                        ip_v6,
                        json.dumps(ports or []),
                        json.dumps(tech_stack or []),
                        utc_now_iso(),
                    ),
                )
                return True
            old_ports = json.loads(existing["ports_json"] or "[]")
            old_stack = json.loads(existing["tech_stack_json"] or "[]")
            merged_ports = old_ports + [p for p in (ports or []) if p not in old_ports]
            merged_stack = sorted(set(old_stack + list(tech_stack or [])))
            conn.execute(
                """
                UPDATE assets SET ip_v4 = ?, ip_v6 = ?, ports_json = ?, tech_stack_json = ?
                WHERE id = ?
                """,
                (
                    ip_v4 or existing["ip_v4"],
                    ip_v6 or existing["ip_v6"],
                    json.dumps(merged_ports),
                    json.dumps(merged_stack),
                    existing["id"],
                ),
            )
            return False

    def list_assets(self, mission_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM assets WHERE mission_id = ? ORDER BY id ASC",
                (mission_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Coverage matrix (deep iterative loop) ---
    def upsert_coverage_area(
        self,
        mission_id: str,
        *,
        area_key: str,
        layer: str,
        title: str,
        priority: float = 50.0,
        status: str = "APPLICABLE",
        reason: str = "",
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO coverage_areas (mission_id, area_key, layer, title, priority, status, reason, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(mission_id, area_key) DO UPDATE SET
                    layer = excluded.layer,
                    title = excluded.title,
                    priority = excluded.priority,
                    status = excluded.status,
                    reason = excluded.reason,
                    updated_at = excluded.updated_at
                """,
                (mission_id, area_key, layer, title, priority, status, reason, utc_now_iso()),
            )

    def update_coverage_area(
        self,
        mission_id: str,
        area_key: str,
        *,
        status: str | None = None,
        tier_tested: int | None = None,
        tries: int | None = None,
        reason: str | None = None,
    ) -> None:
        updates = ["updated_at = ?"]
        params: list[Any] = [utc_now_iso()]
        if status is not None:
            updates.append("status = ?")
            params.append(status)
        if tier_tested is not None:
            updates.append("tier_tested = ?")
            params.append(tier_tested)
        if tries is not None:
            updates.append("tries = ?")
            params.append(tries)
        if reason is not None:
            updates.append("reason = ?")
            params.append(reason)
        params.extend([mission_id, area_key])
        with self._connect() as conn:
            conn.execute(
                f"UPDATE coverage_areas SET {', '.join(updates)} WHERE mission_id = ? AND area_key = ?",
                params,
            )

    def list_coverage_areas(self, mission_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM coverage_areas WHERE mission_id = ? ORDER BY priority DESC, id ASC",
                (mission_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Typed negative constraints (Karpathy DISCARD ratchet) ---
    def add_constraint(
        self,
        mission_id: str,
        *,
        scope_key: str,
        constraint_type: str,
        pattern: str = "",
        remediation: str = "",
    ) -> bool:
        """Store a typed negative constraint. Returns True when it is genuinely new."""
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT id FROM constraints WHERE mission_id = ? AND scope_key = ? AND constraint_type = ? AND pattern = ?",
                (mission_id, scope_key, constraint_type, pattern),
            ).fetchone()
            if existing:
                return False
            conn.execute(
                "INSERT INTO constraints (mission_id, scope_key, constraint_type, pattern, remediation, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (mission_id, scope_key, constraint_type, pattern, remediation, utc_now_iso()),
            )
            return True

    def list_constraints(self, mission_id: str, scope_key: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if scope_key:
                rows = conn.execute(
                    "SELECT * FROM constraints WHERE mission_id = ? AND scope_key = ? ORDER BY id ASC",
                    (mission_id, scope_key),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM constraints WHERE mission_id = ? ORDER BY id ASC",
                    (mission_id,),
                ).fetchall()
            return [dict(r) for r in rows]

    def clear_constraints_by_type(self, mission_id: str, constraint_type: str) -> int:
        """Delete constraints of a given type (e.g. DEAD_VECTOR on wave reset). Returns deleted count."""
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM constraints WHERE mission_id = ? AND constraint_type = ?",
                (mission_id, constraint_type),
            )
            return int(cur.rowcount or 0)

    # --- Command-hash dedup helpers (zero wasted iterations) ---
    def has_command_hash(self, mission_id: str, command_hash: str) -> bool:
        return self.find_try_by_hash(mission_id, command_hash) is not None

    def list_command_hashes(self, mission_id: str) -> set[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT DISTINCT command_hash FROM tries WHERE mission_id = ? AND command_hash IS NOT NULL",
                (mission_id,),
            ).fetchall()
            return {str(r[0]) for r in rows if r[0]}

    # --- Hypotheses ---
    def add_hypothesis(
        self,
        mission_id: str,
        *,
        title: str,
        component: str,
        layer: str,
        priority: float = 50.0,
        max_attempts: int = 3,
        rationale: str = "",
        parent_evidence_ids: list[int] | None = None,
        tier: int = 1,
    ) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO hypotheses (mission_id, title, component, layer, priority, status, attempts, max_attempts, rationale, parent_evidence_ids, tier)
                VALUES (?, ?, ?, ?, ?, 'PENDING', 0, ?, ?, ?, ?)
                """,
                (
                    mission_id,
                    title,
                    component,
                    layer,
                    priority,
                    max_attempts,
                    rationale,
                    json.dumps(parent_evidence_ids or []),
                    max(1, int(tier)),
                ),
            )
            return int(cur.lastrowid)

    def list_hypotheses(self, mission_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM hypotheses WHERE mission_id = ? ORDER BY priority DESC, id ASC",
                (mission_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def update_hypothesis(
        self,
        hypothesis_id: int,
        *,
        status: str | None = None,
        attempts: int | None = None,
        priority: float | None = None,
        tier: int | None = None,
    ) -> None:
        updates: list[str] = []
        params: list[Any] = []
        if status is not None:
            updates.append("status = ?")
            params.append(status)
        if attempts is not None:
            updates.append("attempts = ?")
            params.append(attempts)
        if priority is not None:
            updates.append("priority = ?")
            params.append(priority)
        if tier is not None:
            updates.append("tier = ?")
            params.append(max(1, int(tier)))
        if not updates:
            return
        params.append(hypothesis_id)
        with self._connect() as conn:
            conn.execute(f"UPDATE hypotheses SET {', '.join(updates)} WHERE id = ?", params)

    # --- Tries ---
    def find_try_by_hash(self, mission_id: str, command_hash: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM tries WHERE mission_id = ? AND command_hash = ? ORDER BY id DESC LIMIT 1",
                (mission_id, command_hash),
            ).fetchone()
            return dict(row) if row else None

    def record_try(
        self,
        *,
        mission_id: str,
        step_num: int,
        hypothesis_id: int | None,
        component: str,
        tool_name: str,
        command_hash: str,
        args: list[str],
        duration_s: float,
        exit_code: int,
        outcome_class: str,
        info_gain_score: float,
        ratchet_decision: str,
        lesson_learned: str,
        artifact_path: str,
        summary: dict[str, Any],
    ) -> int:
        now = utc_now_iso()
        safe_args = redact_cli_args(args)
        safe_lesson = redact_secrets_in_text(lesson_learned)
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO tries (
                    mission_id, step_num, hypothesis_id, component, tool_name, command_hash,
                    args_json, duration_s, exit_code, outcome_class, info_gain_score,
                    ratchet_decision, lesson_learned, artifact_path, summary_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mission_id,
                    step_num,
                    hypothesis_id,
                    component,
                    tool_name,
                    command_hash,
                    json.dumps(safe_args),
                    round(duration_s, 3),
                    exit_code,
                    outcome_class,
                    round(info_gain_score, 4),
                    ratchet_decision,
                    safe_lesson,
                    artifact_path,
                    json.dumps(summary),
                    now,
                ),
            )
            try_id = int(cur.lastrowid)

        jsonl_row = {
            "try_id": try_id,
            "mission_id": mission_id,
            "step_num": step_num,
            "hypothesis_id": hypothesis_id,
            "component": component,
            "tool_name": tool_name,
            "command_hash": command_hash,
            "args": safe_args,
            "duration_s": round(duration_s, 3),
            "exit_code": exit_code,
            "outcome_class": outcome_class,
            "info_gain_score": round(info_gain_score, 4),
            "ratchet_decision": ratchet_decision,
            "lesson_learned": safe_lesson,
            "artifact_path": artifact_path,
            "created_at": now,
        }
        with self.tries_jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(jsonl_row, sort_keys=True) + "\n")
        return try_id

    def list_tries(self, mission_id: str, hypothesis_id: int | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if hypothesis_id is not None:
                rows = conn.execute(
                    "SELECT * FROM tries WHERE mission_id = ? AND hypothesis_id = ? ORDER BY id ASC",
                    (mission_id, hypothesis_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM tries WHERE mission_id = ? ORDER BY id ASC",
                    (mission_id,),
                ).fetchall()
            return [dict(r) for r in rows]

    def get_tool_efficiency_stats(self, mission_id: str) -> dict[str, dict[str, Any]]:
        tries = self.list_tries(mission_id)
        grouped: dict[str, list[dict[str, Any]]] = {}
        for t in tries:
            grouped.setdefault(t["tool_name"], []).append(t)
        stats: dict[str, dict[str, Any]] = {}
        for tool, rows in grouped.items():
            total = len(rows)
            kept = sum(1 for r in rows if r["ratchet_decision"] == "KEEP")
            blocked = sum(1 for r in rows if r["outcome_class"] in ("WAF_OR_RATE_LIMITED", "SCOPE_BLOCKED"))
            avg_dur = sum(float(r["duration_s"]) for r in rows) / total
            avg_ig = sum(float(r["info_gain_score"]) for r in rows) / total
            stats[tool] = {
                "runs": total,
                "success_rate": round(kept / total, 3),
                "block_rate": round(blocked / total, 3),
                "avg_duration_s": round(avg_dur, 2),
                "avg_info_gain": round(avg_ig, 4),
            }
        return stats

    # --- Lessons ---
    def add_lesson(
        self,
        mission_id: str,
        *,
        scope_key: str,
        lesson_text: str,
        source_try_id: int | None = None,
        confidence: float = 0.85,
    ) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO lessons (mission_id, scope_key, lesson_text, source_try_id, confidence, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (mission_id, scope_key, lesson_text, source_try_id, confidence, utc_now_iso()),
            )
            return int(cur.lastrowid)

    def list_lessons(self, mission_id: str, scope_key: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if scope_key:
                rows = conn.execute(
                    """
                    SELECT * FROM lessons WHERE mission_id = ? AND (scope_key = ? OR scope_key = 'global')
                    ORDER BY confidence DESC, id DESC LIMIT ?
                    """,
                    (mission_id, scope_key, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM lessons WHERE mission_id = ? ORDER BY id DESC LIMIT ?",
                    (mission_id, limit),
                ).fetchall()
            return [dict(r) for r in rows]

    # --- Findings ---
    def add_finding(
        self,
        mission_id: str,
        *,
        hypothesis_id: int | None,
        try_id: int | None,
        tier: str,
        severity: str,
        title: str,
        cve_cwe: str,
        affected_asset: str,
        verifier_type: str,
        proof_summary: str,
        evidence_paths: list[str],
        root_cause: str,
        recommended_action: str,
    ) -> int:
        with self._connect() as conn:
            # Deduplicate identical verified findings within the same mission
            dup = conn.execute(
                """
                SELECT id FROM findings
                WHERE mission_id = ? AND verifier_type = ? AND affected_asset = ? AND title = ?
                """,
                (mission_id, verifier_type, affected_asset, title),
            ).fetchone()
            if dup:
                return int(dup["id"])
            cur = conn.execute(
                """
                INSERT INTO findings (
                    mission_id, hypothesis_id, try_id, tier, severity, title, cve_cwe,
                    affected_asset, verifier_type, proof_summary, evidence_paths_json,
                    root_cause, recommended_action, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mission_id,
                    hypothesis_id,
                    try_id,
                    tier,
                    severity,
                    title,
                    cve_cwe,
                    affected_asset,
                    verifier_type,
                    proof_summary,
                    json.dumps(evidence_paths),
                    root_cause,
                    recommended_action,
                    utc_now_iso(),
                ),
            )
            return int(cur.lastrowid)

    def list_findings(self, mission_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM findings WHERE mission_id = ? ORDER BY id ASC",
                (mission_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Approvals ---
    def create_approval(
        self,
        mission_id: str,
        *,
        hypothesis_id: int | None,
        component: str,
        action_summary: str,
        risk_level: str,
    ) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO approvals (mission_id, hypothesis_id, component, action_summary, risk_level, status, operator_note, requested_at)
                VALUES (?, ?, ?, ?, ?, 'PENDING', '', ?)
                """,
                (mission_id, hypothesis_id, component, action_summary, risk_level, utc_now_iso()),
            )
            return int(cur.lastrowid)

    def resolve_approval(self, approval_id: int, status: str, operator_note: str = "") -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE approvals SET status = ?, operator_note = ?, resolved_at = ?
                WHERE id = ?
                """,
                (status, operator_note, utc_now_iso(), approval_id),
            )

    def list_approvals(self, mission_id: str, status: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM approvals WHERE mission_id = ? AND status = ? ORDER BY id ASC",
                    (mission_id, status),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM approvals WHERE mission_id = ? ORDER BY id ASC",
                    (mission_id,),
                ).fetchall()
            return [dict(r) for r in rows]

    # --- Checkpoints ---
    def save_checkpoint(self, mission_id: str, step_num: int, rolling_summary: str, context_tokens: int) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO checkpoints (mission_id, step_num, rolling_summary, context_tokens, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (mission_id, step_num, rolling_summary, context_tokens, utc_now_iso()),
            )
            return int(cur.lastrowid)

    def get_latest_checkpoint(self, mission_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM checkpoints WHERE mission_id = ? ORDER BY id DESC LIMIT 1",
                (mission_id,),
            ).fetchone()
            return dict(row) if row else None

    def count_checkpoints(self, mission_id: str) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM checkpoints WHERE mission_id = ?",
                (mission_id,),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    # --- Captured Traffic (TASK-09) ---
    def add_captured_traffic(
        self,
        mission_id: str,
        *,
        method: str,
        url: str,
        normalized_path: str = "/",
        account_label: str = "anonymous",
        timestamp: str | None = None,
        protocol: str = "http",
        request_headers: dict[str, Any] | None = None,
        request_body: str = "",
        response_status: int = 0,
        response_headers: dict[str, Any] | None = None,
        response_body_excerpt: str = "",
        content_type: str = "",
        is_graphql: bool = False,
        graphql_op_name: str = "",
    ) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO captured_traffic (
                    mission_id, account_label, timestamp, protocol, method, url,
                    normalized_path, request_headers_json, request_body,
                    response_status, response_headers_json, response_body_excerpt,
                    content_type, is_graphql, graphql_op_name
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mission_id,
                    account_label or "anonymous",
                    timestamp or utc_now_iso(),
                    protocol or "http",
                    method.upper(),
                    url,
                    normalized_path or "/",
                    json.dumps(request_headers or {}, ensure_ascii=False),
                    request_body or "",
                    int(response_status or 0),
                    json.dumps(response_headers or {}, ensure_ascii=False),
                    response_body_excerpt or "",
                    content_type or "",
                    1 if is_graphql else 0,
                    graphql_op_name or "",
                ),
            )
            return int(cur.lastrowid)

    def list_captured_traffic(
        self,
        mission_id: str,
        *,
        account_label: str | None = None,
        method: str | None = None,
        normalized_path: str | None = None,
        is_graphql: bool | None = None,
        limit: int = 500,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        clauses = ["mission_id = ?"]
        params: list[Any] = [mission_id]
        if account_label is not None:
            clauses.append("account_label = ?")
            params.append(account_label)
        if method is not None:
            clauses.append("method = ?")
            params.append(method.upper())
        if normalized_path is not None:
            clauses.append("normalized_path = ?")
            params.append(normalized_path)
        if is_graphql is not None:
            clauses.append("is_graphql = ?")
            params.append(1 if is_graphql else 0)
        params.extend([max(1, int(limit)), max(0, int(offset))])
        sql = (
            "SELECT * FROM captured_traffic WHERE "
            + " AND ".join(clauses)
            + " ORDER BY id ASC LIMIT ? OFFSET ?"
        )
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["is_graphql"] = bool(d.get("is_graphql"))
                try:
                    d["request_headers"] = json.loads(d.get("request_headers_json") or "{}")
                except json.JSONDecodeError:
                    d["request_headers"] = {}
                try:
                    d["response_headers"] = json.loads(d.get("response_headers_json") or "{}")
                except json.JSONDecodeError:
                    d["response_headers"] = {}
                out.append(d)
            return out

    def count_captured_traffic(self, mission_id: str, *, account_label: str | None = None) -> int:
        with self._connect() as conn:
            if account_label is not None:
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM captured_traffic WHERE mission_id = ? AND account_label = ?",
                    (mission_id, account_label),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM captured_traffic WHERE mission_id = ?",
                    (mission_id,),
                ).fetchone()
            return int(row["cnt"]) if row else 0

    def delete_captured_traffic(self, mission_id: str) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM captured_traffic WHERE mission_id = ?", (mission_id,))
            return int(cur.rowcount or 0)

    # --- Session Vault References (TASK-09; raw secrets live ONLY in 0600 sessions.json) ---
    def upsert_session_vault_ref(
        self,
        mission_id: str,
        *,
        account_label: str,
        vault_path: str,
        origin: str = "",
        token_kinds: list[str] | None = None,
        cookie_names: list[str] | None = None,
        header_names: list[str] | None = None,
        captured_at: str | None = None,
        expires_at: str | None = None,
    ) -> int:
        now = captured_at or utc_now_iso()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO session_vault_refs (
                    mission_id, account_label, vault_path, origin,
                    token_kinds_json, cookie_names_json, header_names_json,
                    captured_at, expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(mission_id, account_label, origin) DO UPDATE SET
                    vault_path = excluded.vault_path,
                    token_kinds_json = excluded.token_kinds_json,
                    cookie_names_json = excluded.cookie_names_json,
                    header_names_json = excluded.header_names_json,
                    captured_at = excluded.captured_at,
                    expires_at = COALESCE(excluded.expires_at, session_vault_refs.expires_at)
                """,
                (
                    mission_id,
                    account_label,
                    vault_path,
                    origin or "",
                    json.dumps(sorted(set(token_kinds or []))),
                    json.dumps(sorted(set(cookie_names or []))),
                    json.dumps(sorted(set(header_names or []))),
                    now,
                    expires_at,
                ),
            )
            return int(cur.lastrowid)

    def list_session_vault_refs(
        self,
        mission_id: str,
        *,
        account_label: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if account_label is not None:
                rows = conn.execute(
                    "SELECT * FROM session_vault_refs WHERE mission_id = ? AND account_label = ? ORDER BY id ASC",
                    (mission_id, account_label),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM session_vault_refs WHERE mission_id = ? ORDER BY id ASC",
                    (mission_id,),
                ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                for src, dst in (
                    ("token_kinds_json", "token_kinds"),
                    ("cookie_names_json", "cookie_names"),
                    ("header_names_json", "header_names"),
                ):
                    try:
                        d[dst] = json.loads(d.get(src) or "[]")
                    except json.JSONDecodeError:
                        d[dst] = []
                out.append(d)
            return out

    def delete_session_vault_ref(self, mission_id: str, account_label: str) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM session_vault_refs WHERE mission_id = ? AND account_label = ?",
                (mission_id, account_label),
            )
            return int(cur.rowcount or 0)

    # --- Directed API Graph Endpoints (TASK-10) ---
    @staticmethod
    def _decode_api_endpoint_row(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["is_graphql"] = bool(d.get("is_graphql"))
        for src, dst, default in (
            ("auth_schemes_json", "auth_schemes", []),
            ("observed_accounts_json", "observed_accounts", []),
            ("path_params_json", "path_params", {}),
            ("query_params_json", "query_params", {}),
            ("request_schema_json", "request_schema", {}),
            ("response_schema_json", "response_schema", {}),
            ("response_statuses_json", "response_statuses", []),
            ("content_types_json", "content_types", []),
            ("graphql_variables_schema_json", "graphql_variables_schema", {}),
            ("sample_traffic_ids_json", "sample_traffic_ids", []),
        ):
            try:
                parsed = json.loads(d.get(src) or json.dumps(default))
                d[dst] = parsed if isinstance(parsed, type(default)) else default
            except json.JSONDecodeError:
                d[dst] = default
        return d

    def get_api_endpoint(
        self,
        mission_id: str,
        *,
        origin: str,
        method: str,
        path_template: str,
        graphql_op_name: str = "",
    ) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM api_endpoints
                WHERE mission_id = ? AND origin = ? AND method = ? AND path_template = ? AND graphql_op_name = ?
                """,
                (mission_id, origin or "", method.upper(), path_template or "/", graphql_op_name or ""),
            ).fetchone()
            return self._decode_api_endpoint_row(row) if row else None

    def upsert_api_endpoint(
        self,
        mission_id: str,
        *,
        origin: str,
        method: str,
        path_template: str,
        graphql_op_name: str = "",
        graphql_op_type: str = "",
        is_graphql: bool = False,
        auth_requirement: str = "unknown",
        auth_schemes: list[str] | None = None,
        observed_accounts: list[str] | None = None,
        path_params: dict[str, Any] | None = None,
        query_params: dict[str, Any] | None = None,
        request_schema: dict[str, Any] | None = None,
        response_schema: dict[str, Any] | None = None,
        response_statuses: list[int] | None = None,
        content_types: list[str] | None = None,
        graphql_variables_schema: dict[str, Any] | None = None,
        source: str = "proxy_capture",
        hit_count: int = 1,
        sample_traffic_ids: list[int] | None = None,
        first_seen_at: str | None = None,
        last_seen_at: str | None = None,
    ) -> int:
        now = utc_now_iso()
        first_ts = first_seen_at or now
        last_ts = last_seen_at or now
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO api_endpoints (
                    mission_id, origin, method, path_template,
                    graphql_op_name, graphql_op_type, is_graphql,
                    auth_requirement, auth_schemes_json, observed_accounts_json,
                    path_params_json, query_params_json,
                    request_schema_json, response_schema_json,
                    response_statuses_json, content_types_json,
                    graphql_variables_schema_json, source, hit_count,
                    sample_traffic_ids_json, first_seen_at, last_seen_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(mission_id, origin, method, path_template, graphql_op_name) DO UPDATE SET
                    graphql_op_type = CASE
                        WHEN excluded.graphql_op_type != '' THEN excluded.graphql_op_type
                        ELSE api_endpoints.graphql_op_type
                    END,
                    is_graphql = MAX(api_endpoints.is_graphql, excluded.is_graphql),
                    auth_requirement = excluded.auth_requirement,
                    auth_schemes_json = excluded.auth_schemes_json,
                    observed_accounts_json = excluded.observed_accounts_json,
                    path_params_json = excluded.path_params_json,
                    query_params_json = excluded.query_params_json,
                    request_schema_json = excluded.request_schema_json,
                    response_schema_json = excluded.response_schema_json,
                    response_statuses_json = excluded.response_statuses_json,
                    content_types_json = excluded.content_types_json,
                    graphql_variables_schema_json = excluded.graphql_variables_schema_json,
                    source = CASE
                        WHEN api_endpoints.source = 'proxy_capture' THEN api_endpoints.source
                        ELSE excluded.source
                    END,
                    hit_count = excluded.hit_count,
                    sample_traffic_ids_json = excluded.sample_traffic_ids_json,
                    last_seen_at = excluded.last_seen_at
                """,
                (
                    mission_id,
                    origin or "",
                    method.upper(),
                    path_template or "/",
                    graphql_op_name or "",
                    graphql_op_type or "",
                    1 if is_graphql else 0,
                    auth_requirement or "unknown",
                    json.dumps(sorted(set(auth_schemes or [])), ensure_ascii=False),
                    json.dumps(sorted(set(observed_accounts or [])), ensure_ascii=False),
                    json.dumps(path_params or {}, ensure_ascii=False),
                    json.dumps(query_params or {}, ensure_ascii=False),
                    json.dumps(request_schema or {}, ensure_ascii=False),
                    json.dumps(response_schema or {}, ensure_ascii=False),
                    json.dumps(sorted(set(int(s) for s in (response_statuses or []) if int(s) > 0))),
                    json.dumps(sorted(set(content_types or [])), ensure_ascii=False),
                    json.dumps(graphql_variables_schema or {}, ensure_ascii=False),
                    source or "proxy_capture",
                    max(1, int(hit_count)),
                    json.dumps(list(dict.fromkeys(int(t) for t in (sample_traffic_ids or []) if int(t) > 0))[:20]),
                    first_ts,
                    last_ts,
                ),
            )
            row = conn.execute(
                """
                SELECT id FROM api_endpoints
                WHERE mission_id = ? AND origin = ? AND method = ? AND path_template = ? AND graphql_op_name = ?
                """,
                (mission_id, origin or "", method.upper(), path_template or "/", graphql_op_name or ""),
            ).fetchone()
            return int(row["id"]) if row else int(cur.lastrowid)

    def list_api_endpoints(
        self,
        mission_id: str,
        *,
        method: str | None = None,
        auth_requirement: str | None = None,
        is_graphql: bool | None = None,
        source: str | None = None,
        origin: str | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        clauses = ["mission_id = ?"]
        params: list[Any] = [mission_id]
        if method is not None:
            clauses.append("method = ?")
            params.append(method.upper())
        if auth_requirement is not None:
            clauses.append("auth_requirement = ?")
            params.append(auth_requirement)
        if is_graphql is not None:
            clauses.append("is_graphql = ?")
            params.append(1 if is_graphql else 0)
        if source is not None:
            clauses.append("source = ?")
            params.append(source)
        if origin is not None:
            clauses.append("origin = ?")
            params.append(origin)
        params.append(max(1, int(limit)))
        sql = (
            "SELECT * FROM api_endpoints WHERE "
            + " AND ".join(clauses)
            + " ORDER BY path_template ASC, method ASC, graphql_op_name ASC LIMIT ?"
        )
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._decode_api_endpoint_row(r) for r in rows]

    def count_api_endpoints(self, mission_id: str) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM api_endpoints WHERE mission_id = ?",
                (mission_id,),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def delete_api_endpoints(self, mission_id: str) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM api_endpoints WHERE mission_id = ?", (mission_id,))
            return int(cur.rowcount or 0)

    # --- Harvested Object Identifiers (TASK-10) ---
    def upsert_harvested_identifier(
        self,
        mission_id: str,
        *,
        account_label: str,
        identifier_name: str,
        identifier_value: str,
        id_type: str = "string_id",
        source_endpoint: str = "",
        location: str = "response_body",
        source_traffic_id: int | None = None,
        observed_at: str | None = None,
    ) -> int:
        now = observed_at or utc_now_iso()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO harvested_identifiers (
                    mission_id, account_label, identifier_name, identifier_value,
                    id_type, source_endpoint, location, source_traffic_id,
                    seen_count, first_seen_at, last_seen_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                ON CONFLICT(mission_id, account_label, identifier_name, identifier_value, source_endpoint, location)
                DO UPDATE SET
                    id_type = excluded.id_type,
                    source_traffic_id = COALESCE(excluded.source_traffic_id, harvested_identifiers.source_traffic_id),
                    seen_count = harvested_identifiers.seen_count + 1,
                    last_seen_at = excluded.last_seen_at
                """,
                (
                    mission_id,
                    account_label or "anonymous",
                    identifier_name,
                    str(identifier_value),
                    id_type or "string_id",
                    source_endpoint or "",
                    location or "response_body",
                    source_traffic_id,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                """
                SELECT id FROM harvested_identifiers
                WHERE mission_id = ? AND account_label = ? AND identifier_name = ?
                  AND identifier_value = ? AND source_endpoint = ? AND location = ?
                """,
                (
                    mission_id,
                    account_label or "anonymous",
                    identifier_name,
                    str(identifier_value),
                    source_endpoint or "",
                    location or "response_body",
                ),
            ).fetchone()
            return int(row["id"]) if row else int(cur.lastrowid)

    def list_harvested_identifiers(
        self,
        mission_id: str,
        *,
        account_label: str | None = None,
        identifier_name: str | None = None,
        id_type: str | None = None,
        source_endpoint: str | None = None,
        location: str | None = None,
        limit: int = 2000,
    ) -> list[dict[str, Any]]:
        clauses = ["mission_id = ?"]
        params: list[Any] = [mission_id]
        if account_label is not None:
            clauses.append("account_label = ?")
            params.append(account_label)
        if identifier_name is not None:
            clauses.append("identifier_name = ?")
            params.append(identifier_name)
        if id_type is not None:
            clauses.append("id_type = ?")
            params.append(id_type)
        if source_endpoint is not None:
            clauses.append("source_endpoint = ?")
            params.append(source_endpoint)
        if location is not None:
            clauses.append("location = ?")
            params.append(location)
        params.append(max(1, int(limit)))
        sql = (
            "SELECT * FROM harvested_identifiers WHERE "
            + " AND ".join(clauses)
            + " ORDER BY account_label ASC, identifier_name ASC, id ASC LIMIT ?"
        )
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def count_harvested_identifiers(
        self,
        mission_id: str,
        *,
        account_label: str | None = None,
    ) -> int:
        with self._connect() as conn:
            if account_label is not None:
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM harvested_identifiers WHERE mission_id = ? AND account_label = ?",
                    (mission_id, account_label),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM harvested_identifiers WHERE mission_id = ?",
                    (mission_id,),
                ).fetchone()
            return int(row["cnt"]) if row else 0

    def delete_harvested_identifiers(self, mission_id: str) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM harvested_identifiers WHERE mission_id = ?", (mission_id,))
            return int(cur.rowcount or 0)

    # --- Authorization Matrix (TASK-14: Autorize-style differential replay) ---

    def upsert_authz_matrix_row(
        self,
        mission_id: str,
        *,
        endpoint_template: str,
        variant: str,
        baseline_status: int,
        replay_status: int,
        verdict: str,
        diff_summary: str,
        evidence_ids: list[str],
        cls: str = "",
        confidence: str = "",
    ) -> int:
        """Insert or refresh one (endpoint_template, variant) verdict row."""
        if verdict not in ("ALLOW", "DENY", "PENDING"):
            raise ValueError(f"invalid authz_matrix verdict: {verdict!r}")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO authz_matrix (
                    mission_id, endpoint_template, variant, class, confidence,
                    baseline_status, replay_status, verdict, diff_summary,
                    evidence_ids_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(mission_id, endpoint_template, variant) DO UPDATE SET
                    class = excluded.class,
                    confidence = excluded.confidence,
                    baseline_status = excluded.baseline_status,
                    replay_status = excluded.replay_status,
                    verdict = excluded.verdict,
                    diff_summary = excluded.diff_summary,
                    evidence_ids_json = excluded.evidence_ids_json,
                    updated_at = excluded.updated_at
                """,
                (
                    mission_id,
                    endpoint_template,
                    variant,
                    cls,
                    confidence,
                    int(baseline_status or 0),
                    int(replay_status or 0),
                    verdict,
                    diff_summary or "",
                    json.dumps(list(evidence_ids or [])),
                    utc_now_iso(),
                ),
            )
            row = conn.execute(
                "SELECT id FROM authz_matrix WHERE mission_id = ? AND endpoint_template = ? AND variant = ?",
                (mission_id, endpoint_template, variant),
            ).fetchone()
            return int(row["id"]) if row else 0

    def list_authz_matrix(
        self,
        mission_id: str,
        *,
        verdict: str | None = None,
        cls: str | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        clauses = ["mission_id = ?"]
        params: list[Any] = [mission_id]
        if verdict is not None:
            clauses.append("verdict = ?")
            params.append(verdict)
        if cls is not None:
            clauses.append("class = ?")
            params.append(cls)
        params.append(max(1, int(limit)))
        sql = "SELECT * FROM authz_matrix WHERE " + " AND ".join(clauses) + " ORDER BY endpoint_template ASC, variant ASC LIMIT ?"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                try:
                    d["evidence_ids"] = json.loads(d.get("evidence_ids_json") or "[]")
                except json.JSONDecodeError:
                    d["evidence_ids"] = []
                out.append(d)
            return out

    def count_authz_matrix(self, mission_id: str, *, verdict: str | None = None) -> dict[str, int]:
        clauses = ["mission_id = ?"]
        params: list[Any] = [mission_id]
        if verdict is not None:
            clauses.append("verdict = ?")
            params.append(verdict)
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT verdict, COUNT(*) AS cnt FROM authz_matrix WHERE " + " AND ".join(clauses) + " GROUP BY verdict",
                params,
            ).fetchall()
            return {str(r["verdict"]): int(r["cnt"]) for r in rows}

    def delete_authz_matrix(self, mission_id: str) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM authz_matrix WHERE mission_id = ?", (mission_id,))
            return int(cur.rowcount or 0)

    # --- TASK-18 out-of-band (OAST) correlation ---

    def upsert_oast_session(
        self,
        mission_id: str,
        *,
        server: str,
        domain: str = "",
        tag: str = "",
        client_pid: int | None = None,
        status: str = "active",
    ) -> int:
        """Register (or refresh) the mission's interaction session for one OAST server."""
        if status not in ("active", "stopped", "failed"):
            raise ValueError(f"invalid oast_sessions status: {status!r}")
        now = utc_now_iso()
        with self._connect() as conn:
            # Explicit conflict target on purpose: `INSERT OR IGNORE` also swallows NOT NULL and
            # FK violations, which silently loses the session row and with it the only handle for
            # resuming or stopping the client after a harness restart.
            conn.execute(
                """
                INSERT INTO oast_sessions (mission_id, server, domain, tag, client_pid, status, started_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (mission_id, server) DO NOTHING
                """,
                (mission_id, server, domain, tag, int(client_pid or 0), status, now),
            )
            # Refresh in place: a re-registration keeps the original started_at, keeps a
            # previously discovered domain when the caller has nothing newer, and stamps the
            # first stop/failure time once.
            conn.execute(
                """
                UPDATE oast_sessions SET
                    domain = CASE WHEN ? <> '' THEN ? ELSE domain END,
                    tag = CASE WHEN ? <> '' THEN ? ELSE tag END,
                    client_pid = COALESCE(?, client_pid),
                    status = ?,
                    stopped_at = CASE WHEN ? = 'active' THEN NULL ELSE COALESCE(stopped_at, ?) END
                WHERE mission_id = ? AND server = ?
                """,
                (domain, domain, tag, tag, client_pid, status, status, now, mission_id, server),
            )
            row = conn.execute(
                "SELECT id FROM oast_sessions WHERE mission_id = ? AND server = ?", (mission_id, server)
            ).fetchone()
            return int(row["id"]) if row else 0

    def list_oast_sessions(self, mission_id: str, *, status: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT * FROM oast_sessions WHERE mission_id = ?"
        params: list[Any] = [mission_id]
        if status:
            sql += " AND status = ?"
            params.append(status)
        sql += " ORDER BY id DESC"
        with self._connect() as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def record_oob_event(
        self,
        mission_id: str,
        *,
        canary: str,
        hypothesis_id: int | None,
        endpoint: str,
        param: str,
        payload_type: str,
        protocol: str,
        matched_label: str,
        raw: dict[str, Any],
        evidence_id: str = "",
    ) -> int | None:
        """Persist one correlated callback. Returns the row id, or None if already recorded."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO oob_callback_events (
                    mission_id, canary, hypothesis_id, endpoint, param, payload_type,
                    protocol, matched_label, raw_json, evidence_id, observed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (mission_id, protocol, matched_label) DO NOTHING
                """,
                (
                    mission_id, canary, hypothesis_id, endpoint, param, payload_type, protocol,
                    matched_label, json.dumps(raw, ensure_ascii=False, default=str)[:20000],
                    evidence_id, utc_now_iso(),
                ),
            )
            return int(cur.lastrowid) if cur.rowcount else None

    def list_oob_events(
        self,
        mission_id: str,
        *,
        hypothesis_id: int | None = None,
        canary: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses = ["mission_id = ?"]
        params: list[Any] = [mission_id]
        if hypothesis_id is not None:
            clauses.append("hypothesis_id = ?")
            params.append(hypothesis_id)
        if canary:
            clauses.append("canary = ?")
            params.append(canary)
        params.append(max(1, int(limit)))
        sql = (
            "SELECT * FROM oob_callback_events WHERE " + " AND ".join(clauses)
            + " ORDER BY observed_at DESC LIMIT ?"
        )
        with self._connect() as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def count_oob_events(self, mission_id: str) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM oob_callback_events WHERE mission_id = ?", (mission_id,)).fetchone()
            return int(row["cnt"]) if row else 0

    def delete_oob_events(self, mission_id: str) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM oob_callback_events WHERE mission_id = ?", (mission_id,))
            return int(cur.rowcount or 0)


class PlaybookMemoryStore:
    """Anonymized cross-mission technique priors (`~/.tools/playbook_memory.db`)."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path).expanduser()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        schema_sql = (REPO_ROOT / "schemas" / "playbook_memory.sql").read_text(encoding="utf-8")
        with self._connect() as conn:
            conn.executescript(schema_sql)
            # Safe migration for pre-existing playbook_memory.db files (deep loop v2 keys).
            cols = {r[1] for r in conn.execute("PRAGMA table_info(technique_priors)").fetchall()}
            for col in ("target_kind", "tech_tag", "variation_id"):
                if col not in cols:
                    conn.execute(f"ALTER TABLE technique_priors ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")

    def record_prior(
        self,
        *,
        tech_stack: str,
        layer: str,
        tool_name: str,
        profile_args_pattern: str,
        succeeded: bool,
        blocked: bool,
        duration_s: float,
        info_gain: float,
        distilled_tip: str,
        target_kind: str = "",
        tech_tag: str = "",
        variation_id: str = "",
    ) -> None:
        safe_stack = anonymize_text(tech_stack)[:80] or "generic"
        safe_args = anonymize_text(profile_args_pattern)[:120]
        safe_tip = anonymize_text(distilled_tip)[:240]
        safe_kind = anonymize_text(target_kind)[:32]
        safe_tag = anonymize_text(tech_tag)[:40]
        safe_var = anonymize_text(variation_id)[:40]
        now = utc_now_iso()

        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM technique_priors
                WHERE tech_stack = ? AND layer = ? AND tool_name = ? AND profile_args_pattern = ?
                """,
                (safe_stack, layer, tool_name, safe_args),
            ).fetchone()
            if row is None:
                conn.execute(
                    """
                    INSERT INTO technique_priors (
                        tech_stack, layer, tool_name, profile_args_pattern,
                        target_kind, tech_tag, variation_id,
                        runs_count, success_count, block_count, avg_duration_s, avg_info_gain,
                        distilled_tip, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        safe_stack,
                        layer,
                        tool_name,
                        safe_args,
                        safe_kind,
                        safe_tag,
                        safe_var,
                        1 if succeeded else 0,
                        1 if blocked else 0,
                        duration_s,
                        info_gain,
                        safe_tip,
                        now,
                    ),
                )
            else:
                runs = int(row["runs_count"]) + 1
                succ = int(row["success_count"]) + (1 if succeeded else 0)
                blk = int(row["block_count"]) + (1 if blocked else 0)
                avg_d = ((float(row["avg_duration_s"]) * int(row["runs_count"])) + duration_s) / runs
                avg_ig = ((float(row["avg_info_gain"]) * int(row["runs_count"])) + info_gain) / runs
                conn.execute(
                    """
                    UPDATE technique_priors
                    SET runs_count = ?, success_count = ?, block_count = ?,
                        avg_duration_s = ?, avg_info_gain = ?, distilled_tip = ?, updated_at = ?,
                        target_kind = CASE WHEN target_kind = '' THEN ? ELSE target_kind END,
                        tech_tag = CASE WHEN tech_tag = '' THEN ? ELSE tech_tag END,
                        variation_id = CASE WHEN variation_id = '' THEN ? ELSE variation_id END
                    WHERE id = ?
                    """,
                    (
                        runs,
                        succ,
                        blk,
                        round(avg_d, 2),
                        round(avg_ig, 4),
                        safe_tip or row["distilled_tip"],
                        now,
                        safe_kind,
                        safe_tag,
                        safe_var,
                        row["id"],
                    ),
                )

    def query_priors(self, *, layer: str | None = None, limit: int = 10) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if layer:
                rows = conn.execute(
                    """
                    SELECT * FROM technique_priors
                    WHERE layer = ?
                    ORDER BY avg_info_gain DESC, success_count DESC LIMIT ?
                    """,
                    (layer, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM technique_priors
                    ORDER BY avg_info_gain DESC, success_count DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def best_prior_score(self, *, layer: str | None = None, tool_name: str | None = None, tech_tag: str | None = None) -> float:
        """Best avg_info_gain among matching anonymized priors (bandit B_playbook term)."""
        sql = "SELECT avg_info_gain FROM technique_priors"
        where: list[str] = []
        params: list[Any] = []
        if layer:
            where.append("layer = ?")
            params.append(layer)
        if tool_name:
            where.append("tool_name = ?")
            params.append(tool_name)
        if tech_tag:
            where.append("(tech_tag = ? OR tech_stack LIKE ?)")
            params.extend([tech_tag, f"%{tech_tag}%"])
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY avg_info_gain DESC LIMIT 1"
        with self._connect() as conn:
            row = conn.execute(sql, params).fetchone()
            return float(row[0]) if row else 0.0


class ContextCompiler:
    """Compiles a minimal, strictly bounded working context ("Context Window as RAM")."""

    def __init__(
        self,
        program_md_path: Path,
        context_window_tokens: int = 65536,
        max_context_ratio: float = 0.60,
    ) -> None:
        self.program_md_path = program_md_path
        self.context_window_tokens = context_window_tokens
        self.max_context_ratio = max_context_ratio
        self.rolling_brief: str = ""
        self.last_compiled_tokens: int = 0

    def load_program_rules(self) -> str:
        if self.program_md_path.exists():
            return self.program_md_path.read_text(encoding="utf-8")
        return "Follow authorized, non-destructive security assessment principles."

    def compile(
        self,
        store: MissionStore,
        mission_id: str,
        *,
        active_hypothesis: dict[str, Any] | None = None,
        ratio_override: float | None = None,
        extra_sections: list[str] | None = None,
        target_profile_summary: str | None = None,
        results_tail: list[dict[str, Any]] | None = None,
    ) -> tuple[str, int, float]:
        """Return (compiled_prompt_context, token_estimate, usage_ratio)."""
        ratio = ratio_override if ratio_override is not None else self.max_context_ratio
        max_tokens = int(self.context_window_tokens * ratio)

        rules = self.load_program_rules()
        mission = store.get_mission(mission_id) or {}
        assets = store.list_assets(mission_id)[:15]
        hypotheses = [
            h for h in store.list_hypotheses(mission_id) if h["status"] in ("PENDING", "ACTIVE", "BLOCKED_APPROVAL")
        ][:12]
        scope_key = active_hypothesis["component"] if active_hypothesis else None
        lessons = store.list_lessons(mission_id, scope_key=scope_key, limit=10)
        stats = store.get_tool_efficiency_stats(mission_id)
        findings = store.list_findings(mission_id)

        if not self.rolling_brief:
            ckpt = store.get_latest_checkpoint(mission_id)
            if ckpt:
                self.rolling_brief = ckpt["rolling_summary"]

        sections = [
            "# SYSTEM RULES (program.md)\n" + rules[:4000],
            f"# MISSION\nID: {mission_id}\nTarget: {mission.get('target', '')}\nMode: {mission.get('autonomy_mode', '')}\nPrompt: {mission.get('prompt', '')[:600]}",
            f"# ROLLING MISSION BRIEF\n{self.rolling_brief or 'Initial assessment phase.'}",
            "# VERIFIED FINDINGS SO FAR\n"
            + ("\n".join(f"- [{f['tier']}/{f['severity']}] {f['title']} ({f['affected_asset']})" for f in findings) or "None yet."),
            "# LEARNED LESSONS (TOP-K)\n"
            + ("\n".join(f"- [{l['scope_key']}] {l['lesson_text']}" for l in lessons) or "None yet."),
            "# TOOL EFFICIENCY STATS\n" + (json.dumps(stats) if stats else "{}"),
            "# DISCOVERED ASSETS\n"
            + ("\n".join(f"- {a['type']} {a['identifier']} ports={a['ports_json']} stack={a['tech_stack_json']}" for a in assets) or "None yet."),
            "# OPEN HYPOTHESES\n"
            + ("\n".join(f"- #{h['id']} [{h['status']}] (prio={h['priority']}, tries={h['attempts']}/{h['max_attempts']}) {h['title']}" for h in hypotheses) or "None."),
        ]
        for section in extra_sections or []:
            if section.strip():
                sections.append(section)
        if target_profile_summary and target_profile_summary.strip():
            sections.append("# TARGET PROFILE (live architecture map)\n" + target_profile_summary[:1600])
        if results_tail:
            tail_lines = [
                f"- it={r.get('iteration')} w={r.get('wave')} [{r.get('layer')}/{r.get('tool')}/{r.get('variation')}] "
                f"{r.get('outcome')} gain={r.get('info_gain')} {r.get('decision')} :: {str(r.get('lesson', ''))[:120]}"
                for r in results_tail[-15:]
            ]
            sections.append("# RESULTS.LEDGER (recent experiments)\n" + "\n".join(tail_lines))

        compiled = "\n\n".join(sections)
        tokens = estimate_tokens(compiled)
        # Hard cap: trim non-essential sections if over budget
        if tokens > max_tokens:
            max_chars = max_tokens * 4
            compiled = compiled[:max_chars] + "\n...[TRIMMED TO CONTEXT RAM BUDGET]"
            tokens = estimate_tokens(compiled)

        self.last_compiled_tokens = tokens
        return compiled, tokens, round(tokens / max(1, self.context_window_tokens), 4)

    def compact(self, store: MissionStore, mission_id: str, step_num: int, target_ratio: float | None = None) -> str:
        """Deterministically compact session state into rolling_brief and persist a checkpoint."""
        tries = store.list_tries(mission_id)
        findings = store.list_findings(mission_id)
        lessons = store.list_lessons(mission_id, limit=8)
        assets = store.list_assets(mission_id)
        kept = sum(1 for t in tries if t["ratchet_decision"] == "KEEP")
        discarded = len(tries) - kept

        lines = [
            f"Step {step_num} compact brief: {len(assets)} assets, {len(findings)} verified findings, {len(tries)} tries (KEEP={kept}, DISCARD={discarded}).",
        ]
        if findings:
            lines.append("Proven: " + "; ".join(f"{f['tier']}:{f['title']}" for f in findings[:6]))
        if lessons:
            lines.append("Key lessons: " + " | ".join(l["lesson_text"] for l in lessons[:5]))
        summary = "\n".join(lines)
        self.rolling_brief = summary

        _, tokens, _ = self.compile(store, mission_id, ratio_override=target_ratio)
        store.save_checkpoint(mission_id, step_num, summary, tokens)
        return summary
