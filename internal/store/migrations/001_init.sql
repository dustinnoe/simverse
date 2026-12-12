-- Simverse v0.1 cross-dialect initial schema (SQLite & PostgreSQL)
-- Discipline: TEXT UUIDv7 PKs, TEXT RFC3339 UTC timestamps, JSON payloads

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    protocol TEXT NOT NULL,
    twin TEXT NOT NULL,
    method TEXT NOT NULL,
    host TEXT NOT NULL,
    path TEXT NOT NULL,
    query TEXT NOT NULL DEFAULT '',
    remote_addr TEXT NOT NULL DEFAULT '',
    request_headers TEXT NOT NULL DEFAULT '{}',
    request_body TEXT NOT NULL DEFAULT '',
    status_code INTEGER NOT NULL DEFAULT 0,
    duration_ms BIGINT NOT NULL DEFAULT 0,
    fault_applied TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_twin_created ON audit_logs (twin, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs (created_at);

CREATE TABLE IF NOT EXISTS twin_records (
    id TEXT PRIMARY KEY,
    twin TEXT NOT NULL,
    kind TEXT NOT NULL,
    record_key TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (twin, kind, record_key)
);

CREATE INDEX IF NOT EXISTS idx_twin_records_lookup ON twin_records (twin, kind);

CREATE TABLE IF NOT EXISTS snapshots (
    name TEXT PRIMARY KEY,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL
);
