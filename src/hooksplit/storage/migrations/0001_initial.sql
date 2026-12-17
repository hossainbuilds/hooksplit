-- HookSplit Initial Schema (0001_initial.sql)
-- Requires SQLite >= 3.38 with STRICT tables and FTS5 enabled.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at_ms INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS endpoints (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE
        CHECK (length(slug) BETWEEN 3 AND 64),
    name TEXT NOT NULL
        CHECK (length(name) BETWEEN 1 AND 120),
    provider TEXT NOT NULL
        CHECK (provider IN ('generic','stripe','github','whatsapp','telegram','discord','shopify','slack')),
    delivery_mode TEXT NOT NULL DEFAULT 'async_queue'
        CHECK (delivery_mode IN ('async_queue','sync_passthrough','discord_auto_defer')),
    target_url TEXT NOT NULL
        CHECK (target_url LIKE 'http://%' OR target_url LIKE 'https://%'),
    encrypted_secrets BLOB NOT NULL,
    reject_invalid_sig INTEGER NOT NULL DEFAULT 1
        CHECK (reject_invalid_sig IN (0, 1)),
    max_attempts INTEGER NOT NULL DEFAULT 8
        CHECK (max_attempts BETWEEN 1 AND 20),
    timeout_ms INTEGER NOT NULL DEFAULT 10000
        CHECK (timeout_ms BETWEEN 500 AND 30000),
    concurrency_limit INTEGER NOT NULL DEFAULT 5
        CHECK (concurrency_limit BETWEEN 1 AND 50),
    retry_on_4xx INTEGER NOT NULL DEFAULT 0
        CHECK (retry_on_4xx IN (0, 1)),
    rate_limit_rps INTEGER NOT NULL DEFAULT 100
        CHECK (rate_limit_rps BETWEEN 1 AND 5000),
    redact_headers_json TEXT NOT NULL DEFAULT '["authorization","cookie","set-cookie","x-api-key","x-telegram-bot-api-secret-token"]',
    redact_json_paths TEXT NOT NULL DEFAULT '[]',
    circuit_state TEXT NOT NULL DEFAULT 'closed'
        CHECK (circuit_state IN ('closed','open','half_open')),
    consecutive_failures INTEGER NOT NULL DEFAULT 0
        CHECK (consecutive_failures >= 0),
    circuit_open_until_ms INTEGER,
    is_enabled INTEGER NOT NULL DEFAULT 1
        CHECK (is_enabled IN (0, 1)),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    endpoint_id TEXT NOT NULL
        REFERENCES endpoints(id) ON DELETE RESTRICT,
    provider TEXT NOT NULL,
    provider_event_id TEXT,
    provider_event_type TEXT,
    http_method TEXT NOT NULL,
    query_string TEXT NOT NULL DEFAULT '',
    headers_json TEXT NOT NULL,
    raw_body BLOB NOT NULL,
    body_size_bytes INTEGER NOT NULL
        CHECK (body_size_bytes >= 0),
    body_sha256 TEXT NOT NULL,
    signature_valid INTEGER NOT NULL
        CHECK (signature_valid IN (-1, 0, 1)),
    signature_error TEXT,
    status TEXT NOT NULL
        CHECK (status IN ('queued','delivering','delivering_sync','retry_scheduled','delivered','dead_letter','failed_sync','rejected')),
    attempt_count INTEGER NOT NULL DEFAULT 0
        CHECK (attempt_count >= 0),
    next_attempt_at_ms INTEGER,
    locked_until_ms INTEGER,
    lock_owner TEXT,
    dead_letter_reason TEXT,
    last_error TEXT,
    last_response_status INTEGER,
    received_at_ms INTEGER NOT NULL,
    delivered_at_ms INTEGER,
    updated_at_ms INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS delivery_attempts (
    id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL
        REFERENCES events(id) ON DELETE CASCADE,
    attempt_number INTEGER NOT NULL
        CHECK (attempt_number >= 1),
    attempt_kind TEXT NOT NULL
        CHECK (attempt_kind IN ('scheduled','sync_passthrough','manual_replay')),
    destination_url TEXT NOT NULL,
    is_production_target INTEGER NOT NULL
        CHECK (is_production_target IN (0, 1)),
    request_started_at_ms INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL
        CHECK (duration_ms >= 0),
    response_status INTEGER,
    response_headers_json TEXT,
    response_body_excerpt BLOB,
    outcome TEXT NOT NULL
        CHECK (outcome IN ('success','http_error','timeout','network_error','ssrf_blocked')),
    error_detail TEXT,
    UNIQUE (event_id, attempt_number)
) STRICT;

CREATE TABLE IF NOT EXISTS api_tokens (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_sha256 TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL
        CHECK (role IN ('admin','operator','tap','metrics','mcp_local')),
    scoped_endpoint_ids_json TEXT,
    expires_at_ms INTEGER,
    last_used_at_ms INTEGER,
    revoked_at_ms INTEGER,
    created_at_ms INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    client_ip TEXT NOT NULL DEFAULT '',
    created_at_ms INTEGER NOT NULL
) STRICT;

CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    event_id UNINDEXED,
    provider_event_id,
    provider_event_type,
    payload_text,
    tokenize = 'unicode61'
);

CREATE INDEX IF NOT EXISTS idx_events_due_queue
    ON events (next_attempt_at_ms, endpoint_id)
    WHERE status IN ('queued', 'retry_scheduled');

CREATE INDEX IF NOT EXISTS idx_events_stale_leases
    ON events (locked_until_ms)
    WHERE status = 'delivering';

CREATE INDEX IF NOT EXISTS idx_events_endpoint_received
    ON events (endpoint_id, received_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_events_status_received
    ON events (status, received_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_events_provider_event_id
    ON events (endpoint_id, provider_event_id)
    WHERE provider_event_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_attempts_event_num
    ON delivery_attempts (event_id, attempt_number DESC);

CREATE INDEX IF NOT EXISTS idx_events_retention
    ON events (received_at_ms)
    WHERE status IN ('delivered', 'rejected', 'failed_sync');

CREATE INDEX IF NOT EXISTS idx_events_dlq_retention
    ON events (received_at_ms)
    WHERE status = 'dead_letter';

CREATE INDEX IF NOT EXISTS idx_audit_logs_created
    ON audit_logs (created_at_ms);
