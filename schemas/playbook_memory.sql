-- SQLite schema for cross-mission anonymized technique priors: ~/.tools/playbook_memory.db
-- Strictly excludes target IPs, domains, SSIDs, credentials, or raw loot.

PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS technique_priors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tech_stack TEXT NOT NULL,
    layer TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    profile_args_pattern TEXT NOT NULL,
    target_kind TEXT NOT NULL DEFAULT '',
    tech_tag TEXT NOT NULL DEFAULT '',
    variation_id TEXT NOT NULL DEFAULT '',
    runs_count INTEGER NOT NULL DEFAULT 1,
    success_count INTEGER NOT NULL DEFAULT 0,
    block_count INTEGER NOT NULL DEFAULT 0,
    avg_duration_s REAL NOT NULL DEFAULT 0.0,
    avg_info_gain REAL NOT NULL DEFAULT 0.0,
    distilled_tip TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    UNIQUE(tech_stack, layer, tool_name, profile_args_pattern)
);

CREATE INDEX IF NOT EXISTS idx_priors_stack_layer ON technique_priors(tech_stack, layer);
CREATE INDEX IF NOT EXISTS idx_priors_tool ON technique_priors(tool_name);
