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
    max_hours REAL NOT NULL DEFAULT 0.0,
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

-- Phase 2 (TASK-09): Managed mitmproxy captured HTTP/HTTPS/GraphQL/WebSocket traffic & session vault refs
CREATE TABLE IF NOT EXISTS captured_traffic (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    account_label TEXT NOT NULL DEFAULT 'anonymous',
    timestamp TEXT NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'http',
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    normalized_path TEXT NOT NULL DEFAULT '/',
    request_headers_json TEXT NOT NULL DEFAULT '{}',
    request_body TEXT NOT NULL DEFAULT '',
    response_status INTEGER NOT NULL DEFAULT 0,
    response_headers_json TEXT NOT NULL DEFAULT '{}',
    response_body_excerpt TEXT NOT NULL DEFAULT '',
    content_type TEXT NOT NULL DEFAULT '',
    is_graphql INTEGER NOT NULL DEFAULT 0,
    graphql_op_name TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (mission_id) REFERENCES missions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS session_vault_refs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    account_label TEXT NOT NULL,
    vault_path TEXT NOT NULL,
    origin TEXT NOT NULL DEFAULT '',
    token_kinds_json TEXT NOT NULL DEFAULT '[]',
    cookie_names_json TEXT NOT NULL DEFAULT '[]',
    header_names_json TEXT NOT NULL DEFAULT '[]',
    captured_at TEXT NOT NULL,
    expires_at TEXT DEFAULT NULL,
    UNIQUE(mission_id, account_label, origin),
    FOREIGN KEY (mission_id) REFERENCES missions(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_captured_traffic_mission_ts ON captured_traffic(mission_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_captured_traffic_mission_path ON captured_traffic(mission_id, method, normalized_path);
CREATE INDEX IF NOT EXISTS idx_captured_traffic_account ON captured_traffic(mission_id, account_label);
CREATE INDEX IF NOT EXISTS idx_session_vault_refs_mission ON session_vault_refs(mission_id, account_label);

-- Phase 2 (TASK-10): Directed API Graph & Object-ID Harvester
CREATE TABLE IF NOT EXISTS api_endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    origin TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL,
    path_template TEXT NOT NULL,
    graphql_op_name TEXT NOT NULL DEFAULT '',
    graphql_op_type TEXT NOT NULL DEFAULT '',
    is_graphql INTEGER NOT NULL DEFAULT 0,
    auth_requirement TEXT NOT NULL DEFAULT 'unknown',
    auth_schemes_json TEXT NOT NULL DEFAULT '[]',
    observed_accounts_json TEXT NOT NULL DEFAULT '[]',
    path_params_json TEXT NOT NULL DEFAULT '{}',
    query_params_json TEXT NOT NULL DEFAULT '{}',
    request_schema_json TEXT NOT NULL DEFAULT '{}',
    response_schema_json TEXT NOT NULL DEFAULT '{}',
    response_statuses_json TEXT NOT NULL DEFAULT '[]',
    content_types_json TEXT NOT NULL DEFAULT '[]',
    graphql_variables_schema_json TEXT NOT NULL DEFAULT '{}',
    source TEXT NOT NULL DEFAULT 'proxy_capture',
    hit_count INTEGER NOT NULL DEFAULT 1,
    sample_traffic_ids_json TEXT NOT NULL DEFAULT '[]',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    UNIQUE(mission_id, origin, method, path_template, graphql_op_name),
    FOREIGN KEY (mission_id) REFERENCES missions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS harvested_identifiers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    account_label TEXT NOT NULL DEFAULT 'anonymous',
    identifier_name TEXT NOT NULL,
    identifier_value TEXT NOT NULL,
    id_type TEXT NOT NULL DEFAULT 'string_id',
    source_endpoint TEXT NOT NULL DEFAULT '',
    location TEXT NOT NULL DEFAULT 'response_body',
    source_traffic_id INTEGER DEFAULT NULL,
    seen_count INTEGER NOT NULL DEFAULT 1,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    UNIQUE(mission_id, account_label, identifier_name, identifier_value, source_endpoint, location),
    FOREIGN KEY (mission_id) REFERENCES missions(id) ON DELETE CASCADE,
    FOREIGN KEY (source_traffic_id) REFERENCES captured_traffic(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_api_endpoints_mission ON api_endpoints(mission_id, method, path_template);
CREATE INDEX IF NOT EXISTS idx_api_endpoints_auth ON api_endpoints(mission_id, auth_requirement);
CREATE INDEX IF NOT EXISTS idx_api_endpoints_graphql ON api_endpoints(mission_id, is_graphql);
CREATE INDEX IF NOT EXISTS idx_harvested_ids_mission_account ON harvested_identifiers(mission_id, account_label);
CREATE INDEX IF NOT EXISTS idx_harvested_ids_mission_name ON harvested_identifiers(mission_id, identifier_name);
CREATE INDEX IF NOT EXISTS idx_harvested_ids_mission_value ON harvested_identifiers(mission_id, identifier_value);

-- TASK-14: Autorize-style dual-account differential authorization matrix.
-- One row per (endpoint_template, variant) replay verdict for a mission.
CREATE TABLE IF NOT EXISTS authz_matrix (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    endpoint_template TEXT NOT NULL,
    variant TEXT NOT NULL,
    class TEXT NOT NULL DEFAULT '',
    confidence TEXT NOT NULL DEFAULT '',
    baseline_status INTEGER NOT NULL DEFAULT 0,
    replay_status INTEGER NOT NULL DEFAULT 0,
    verdict TEXT NOT NULL CHECK (verdict IN ('ALLOW', 'DENY', 'PENDING')),
    diff_summary TEXT NOT NULL DEFAULT '',
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL,
    UNIQUE(mission_id, endpoint_template, variant),
    FOREIGN KEY (mission_id) REFERENCES missions(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_authz_matrix_mission ON authz_matrix(mission_id, verdict);
CREATE INDEX IF NOT EXISTS idx_authz_matrix_class ON authz_matrix(mission_id, class);

-- TASK-15 additive history. Capture columns are migrated before their index.
CREATE TABLE IF NOT EXISTS http_replays (
    id TEXT PRIMARY KEY,
    mission_id TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
    traffic_id INTEGER,
    baseline_id TEXT,
    created_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_replay_mission ON http_replays(mission_id, created_at DESC);
CREATE TABLE IF NOT EXISTS poc_runs (
    id TEXT PRIMARY KEY,
    mission_id TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

-- TASK-18: out-of-band (OAST) correlation for blind vulnerability proof.
-- One row per interaction-platform session; one row per correlated callback.
-- A canary is a mission-tagged unique DNS label handed to the target inside a payload
-- (blind SSRF / XXE / SSTI / cmdi / SQLi-DNS / header injection). An event row means the
-- target actually resolved or requested that label, which is proof of execution rather than
-- a timing or error-string guess.
CREATE TABLE IF NOT EXISTS oast_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
    server TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL DEFAULT '',
    tag TEXT NOT NULL DEFAULT '',
    client_pid INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'stopped', 'failed')),
    started_at TEXT NOT NULL,
    stopped_at TEXT,
    UNIQUE (mission_id, server)
);

CREATE INDEX IF NOT EXISTS idx_oast_sessions_mission ON oast_sessions(mission_id, status);

CREATE TABLE IF NOT EXISTS oob_callback_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
    canary TEXT NOT NULL,
    hypothesis_id INTEGER,
    endpoint TEXT NOT NULL DEFAULT '',
    param TEXT NOT NULL DEFAULT '',
    payload_type TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT '',
    matched_label TEXT NOT NULL DEFAULT '',
    raw_json TEXT NOT NULL DEFAULT '{}',
    evidence_id TEXT NOT NULL DEFAULT '',
    observed_at TEXT NOT NULL,
    UNIQUE (mission_id, protocol, matched_label)
);

CREATE INDEX IF NOT EXISTS idx_oob_events_mission ON oob_callback_events(mission_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_oob_events_hypothesis ON oob_callback_events(mission_id, hypothesis_id);
