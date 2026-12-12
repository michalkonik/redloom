-- SQLite schema for per-mission state: ~/.tools/missions/<mission_id>/mission.db

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS missions (
    id TEXT PRIMARY KEY,
    prompt TEXT NOT NULL,
    target TEXT NOT NULL,
    command_type TEXT NOT NULL DEFAULT 'freeform',
    autonomy_mode TEXT NOT NULL DEFAULT 'semi-autonomous',
    status TEXT NOT NULL DEFAULT 'INTAKE',
    started_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    max_hours REAL NOT NULL DEFAULT 6.0,
    config_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS chat_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (mission_id) REFERENCES missions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    type TEXT NOT NULL,
    identifier TEXT NOT NULL,
    ip_v4 TEXT DEFAULT '',
    ip_v6 TEXT DEFAULT '',
    ports_json TEXT NOT NULL DEFAULT '[]',
    tech_stack_json TEXT NOT NULL DEFAULT '[]',
    discovered_at TEXT NOT NULL,
    UNIQUE(mission_id, type, identifier),
    FOREIGN KEY (mission_id) REFERENCES missions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS hypotheses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    title TEXT NOT NULL,
    component TEXT NOT NULL,
    layer TEXT NOT NULL,
    priority REAL NOT NULL DEFAULT 50.0,
    status TEXT NOT NULL DEFAULT 'PENDING',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    rationale TEXT NOT NULL DEFAULT '',
    parent_evidence_ids TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY (mission_id) REFERENCES missions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    step_num INTEGER NOT NULL,
    hypothesis_id INTEGER,
    component TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    command_hash TEXT NOT NULL,
    args_json TEXT NOT NULL DEFAULT '[]',
    duration_s REAL NOT NULL DEFAULT 0.0,
    exit_code INTEGER NOT NULL DEFAULT 0,
    outcome_class TEXT NOT NULL,
    info_gain_score REAL NOT NULL DEFAULT 0.0,
    ratchet_decision TEXT NOT NULL,
    lesson_learned TEXT NOT NULL DEFAULT '',
    artifact_path TEXT NOT NULL DEFAULT '',
    summary_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (mission_id) REFERENCES missions(id) ON DELETE CASCADE,
    FOREIGN KEY (hypothesis_id) REFERENCES hypotheses(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS lessons (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    lesson_text TEXT NOT NULL,
    source_try_id INTEGER,
    confidence REAL NOT NULL DEFAULT 0.8,
    created_at TEXT NOT NULL,
    FOREIGN KEY (mission_id) REFERENCES missions(id) ON DELETE CASCADE,
    FOREIGN KEY (source_try_id) REFERENCES tries(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    hypothesis_id INTEGER,
    try_id INTEGER,
    tier TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    cve_cwe TEXT NOT NULL DEFAULT '',
    affected_asset TEXT NOT NULL,
    verifier_type TEXT NOT NULL,
    proof_summary TEXT NOT NULL,
    evidence_paths_json TEXT NOT NULL DEFAULT '[]',
    root_cause TEXT NOT NULL DEFAULT '',
    recommended_action TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (mission_id) REFERENCES missions(id) ON DELETE CASCADE,
    FOREIGN KEY (hypothesis_id) REFERENCES hypotheses(id) ON DELETE SET NULL,
    FOREIGN KEY (try_id) REFERENCES tries(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    hypothesis_id INTEGER,
    component TEXT NOT NULL,
    action_summary TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    operator_note TEXT NOT NULL DEFAULT '',
    requested_at TEXT NOT NULL,
    resolved_at TEXT DEFAULT NULL,
    FOREIGN KEY (mission_id) REFERENCES missions(id) ON DELETE CASCADE,
    FOREIGN KEY (hypothesis_id) REFERENCES hypotheses(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS checkpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    step_num INTEGER NOT NULL,
    rolling_summary TEXT NOT NULL,
    context_tokens INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (mission_id) REFERENCES missions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS coverage_areas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    area_key TEXT NOT NULL,
    layer TEXT NOT NULL,
    title TEXT NOT NULL,
    priority REAL NOT NULL DEFAULT 50.0,
    status TEXT NOT NULL DEFAULT 'APPLICABLE',
    tier_tested INTEGER NOT NULL DEFAULT 0,
    tries INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    UNIQUE(mission_id, area_key),
    FOREIGN KEY (mission_id) REFERENCES missions(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tries_mission_hash ON tries(mission_id, command_hash);
CREATE INDEX IF NOT EXISTS idx_tries_hypothesis ON tries(hypothesis_id);
CREATE INDEX IF NOT EXISTS idx_hypotheses_mission_status ON hypotheses(mission_id, status);
CREATE INDEX IF NOT EXISTS idx_lessons_scope ON lessons(mission_id, scope_key);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(mission_id, status);
CREATE INDEX IF NOT EXISTS idx_findings_mission ON findings(mission_id, tier, severity);
CREATE TABLE IF NOT EXISTS constraints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    constraint_type TEXT NOT NULL,
    pattern TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (mission_id) REFERENCES missions(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_coverage_mission_status ON coverage_areas(mission_id, status, priority DESC);
CREATE INDEX IF NOT EXISTS idx_constraints_mission_scope ON constraints(mission_id, scope_key);
