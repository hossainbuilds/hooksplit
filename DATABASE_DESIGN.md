# HookSplit — Database Design (`DATABASE_DESIGN.md`)

> **Status:** Stage One Database Specification (Pre-Implementation)  
> **Engine:** Embedded SQLite `>=3.38` (Verified local runtime: `SQLite 3.49.1` with `FTS5` & `JSON1`)  
> **Governing Invariants:** `INV-03`, `INV-08`, `INV-09`, `INV-12`

---

## 1. SQLite Configuration & Durability Analysis

Every SQLite connection opened by HookSplit executes the following connection initialization pragmas:

```sql
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

The single writer connection additionally configures at startup:

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;          -- Configurable via HOOKSPLIT_SQLITE_SYNCHRONOUS (FULL | NORMAL)
PRAGMA wal_autocheckpoint = 1000;   -- Checkpoint target at ~4 MB (4096-byte pages)
PRAGMA auto_vacuum = INCREMENTAL;   -- Set prior to initial table creation so pruned pages reclaim disk
PRAGMA temp_store = MEMORY;
```

### Verified SQLite WAL Behavior & Honest Trade-Offs (Per Official SQLite Documentation)
1. **Concurrency Model:** WAL mode allows multiple concurrent read transactions alongside **at most one active write transaction**. HookSplit eliminates intra-process `SQLITE_BUSY` contention by routing all `INSERT` / `UPDATE` / `DELETE` statements through a single serialized `ThreadPoolExecutor(max_workers=1)` writer queue (`INV-08`), while API/UI read queries execute against a bounded pool of read-only connections (`sqlite3.connect("file:...?mode=ro", uri=True)`).
2. **Durability (`synchronous = FULL` vs. `NORMAL`):**
   - With `PRAGMA synchronous = FULL` (HookSplit default), SQLite issues an OS file sync (`FlushFileBuffers` on Windows, `fsync` on Linux) on every WAL commit. Once `/in/{slug}` returns `200 OK`, the event survives both process crashes and sudden OS/power loss (assuming truthful disk controller cache flushing).
   - With `PRAGMA synchronous = NORMAL`, commits avoid per-transaction `fsync` (higher burst write rate on slow spinning/network disks), remaining corruption-safe across crashes, though an OS kernel panic or power cut prior to the next checkpoint sync can roll back the final un-synced WAL frames. Operators choose explicitly; HookSplit defaults to safety (`FULL`) and makes zero unbenchmarked throughput claims.
3. **Filesystem Constraint:** SQLite WAL uses shared-memory (`-shm`) mmap coordination and **requires a local POSIX or Windows NTFS filesystem** (e.g., local NVMe/SSD or Docker host-mounted local volume). Network filesystems (`NFS`, `SMB`) do not support reliable WAL locking and are explicitly unsupported.

---

## 2. Entity-Relationship Diagram

```mermaid
erDiagram
    ENDPOINTS ||--o{ EVENTS : "ingests"
    EVENTS ||--o{ DELIVERY_ATTEMPTS : "records"
    API_TOKENS ||--o{ AUDIT_LOGS : "performs"

    ENDPOINTS {
        text id PK "ep_<ulid/hex>"
        text slug UK "URL slug [a-z0-9-]{3,64}"
        text name "Human label"
        text provider "stripe|github|whatsapp|discord|telegram|shopify|slack|generic"
        text delivery_mode "async_queue|sync_passthrough|discord_auto_defer"
        text target_url "Validated downstream HTTPS/HTTP URL"
        blob encrypted_secrets "Fernet-encrypted JSON of provider & downstream secrets"
        integer reject_invalid_sig "1=reject 401, 0=capture flagged"
        integer max_attempts "1..20 (default 8)"
        integer timeout_ms "500..30000 (default 10000; <=2500 for sync discord)"
        integer concurrency_limit "1..50 (default 5)"
        integer retry_on_4xx "0 or 1 (default 0)"
        integer rate_limit_rps "Max inbound req/sec per endpoint (default 100)"
        text redact_headers_json "JSON array of lowercase header names"
        text redact_json_paths "JSON array of dot paths to scrub"
        text circuit_state "closed|open|half_open"
        integer consecutive_failures "Counter for circuit breaker"
        integer circuit_open_until_ms "Epoch ms or NULL"
        integer is_enabled "1=active, 0=paused/disabled"
        integer created_at_ms "Epoch ms UTC"
        integer updated_at_ms "Epoch ms UTC"
    }

    EVENTS {
        text id PK "evt_<sortable-id>"
        text endpoint_id FK "References endpoints(id)"
        text provider "Snapshot of provider type"
        text provider_event_id "Extracted idempotency ID (e.g. X-GitHub-Delivery) or NULL"
        text provider_event_type "Extracted type (e.g. invoice.paid) or NULL"
        text http_method "POST|PUT|PATCH"
        text query_string "Raw query string"
        text headers_json "Redacted/canonical JSON list of [name, value] pairs"
        blob raw_body "Exact unmodified request bytes"
        integer body_size_bytes "Length of raw_body"
        text body_sha256 "Hex SHA-256 of raw_body"
        integer signature_valid "1=valid, 0=invalid, -1=not_configured"
        text signature_error "Failure code or NULL"
        text status "queued|delivering|delivering_sync|retry_scheduled|delivered|dead_letter|failed_sync|rejected"
        integer attempt_count "Completed delivery attempts"
        integer next_attempt_at_ms "Epoch ms for next scheduled delivery or NULL"
        integer locked_until_ms "Worker lease expiry epoch ms or NULL"
        text lock_owner "Worker task ID or NULL"
        text dead_letter_reason "Reason code when status=dead_letter"
        text last_error "Summary of latest failure or NULL"
        integer last_response_status "HTTP status from latest attempt or NULL"
        integer received_at_ms "Epoch ms UTC"
        integer delivered_at_ms "Epoch ms UTC or NULL"
        integer updated_at_ms "Epoch ms UTC"
    }

    DELIVERY_ATTEMPTS {
        text id PK "dlv_<sortable-id>"
        text event_id FK "References events(id) ON DELETE CASCADE"
        integer attempt_number "1, 2, ..."
        text attempt_kind "scheduled|sync_passthrough|manual_replay"
        text destination_url "Actual URL used for this attempt"
        integer is_production_target "1=prod target, 0=local/sandbox override"
        integer request_started_at_ms "Epoch ms UTC"
        integer duration_ms "Elapsed ms"
        integer response_status "HTTP status code or NULL on network error"
        text response_headers_json "Truncated JSON headers or NULL"
        blob response_body_excerpt "Up to 65,536 bytes of downstream response"
        text outcome "success|http_error|timeout|network_error|ssrf_blocked"
        text error_detail "Diagnostic message or NULL"
    }

    API_TOKENS {
        text id PK "tok_<id>"
        text name "Label (e.g. laptop-tap, ci-metrics)"
        text token_prefix "First 10 chars for UI identification (hst_a1b2...)"
        text token_sha256 UK "Hex SHA-256 of full bearer token"
        text role "admin|operator|tap|metrics|mcp_local"
        text scoped_endpoint_ids_json "NULL for all, or JSON array of endpoint IDs"
        integer expires_at_ms "Epoch ms or NULL"
        integer last_used_at_ms "Epoch ms or NULL"
        integer revoked_at_ms "Epoch ms or NULL"
        integer created_at_ms "Epoch ms UTC"
    }

    AUDIT_LOGS {
        integer id PK "AUTOINCREMENT"
        text actor "admin_session|tok_<id>|cli_local|mcp"
        text action "endpoint.create|endpoint.update|event.replay|token.create|..."
        text target_type "endpoint|event|token|system"
        text target_id "Entity ID"
        text detail_json "Sanitized metadata JSON"
        text client_ip "Source IP or stdio"
        integer created_at_ms "Epoch ms UTC"
    }
```

---

## 3. Complete DDL Schema (`0001_initial.sql`)

```sql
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
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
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

-- Full-Text Search virtual table indexing UTF-8 decodable text payloads & metadata
CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    event_id UNINDEXED,
    provider_event_id,
    provider_event_type,
    payload_text,
    tokenize = 'unicode61'
);
```

*(Note: SQLite `STRICT` tables, available since SQLite `3.37.0` and verified on local `3.49.1`, enforce strict column type affinity so accidental type mismatches fail immediately rather than coercing silently. `headers_json` stores an ordered JSON array of `[header_name, header_value]` pairs so multi-valued headers and exact casing are preserved without lossy dict flattening.)*

---

## 4. Index Strategy

```sql
-- Fast worker polling for due queued/retry events & lease expiry recovery
CREATE INDEX IF NOT EXISTS idx_events_due_queue
    ON events (next_attempt_at_ms, endpoint_id)
    WHERE status IN ('queued', 'retry_scheduled');

CREATE INDEX IF NOT EXISTS idx_events_stale_leases
    ON events (locked_until_ms)
    WHERE status = 'delivering';

-- Fast dashboard & API filtering by endpoint, status, and chronological cursor
CREATE INDEX IF NOT EXISTS idx_events_endpoint_received
    ON events (endpoint_id, received_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_events_status_received
    ON events (status, received_at_ms DESC);

-- Provider idempotency / duplicate inspection lookup
CREATE INDEX IF NOT EXISTS idx_events_provider_event_id
    ON events (endpoint_id, provider_event_id)
    WHERE provider_event_id IS NOT NULL;

-- Fast attempt timeline per event
CREATE INDEX IF NOT EXISTS idx_attempts_event_num
    ON delivery_attempts (event_id, attempt_number DESC);

-- Fast TTL retention batch sweeps
CREATE INDEX IF NOT EXISTS idx_events_retention
    ON events (received_at_ms)
    WHERE status IN ('delivered', 'rejected', 'failed_sync');

CREATE INDEX IF NOT EXISTS idx_events_dlq_retention
    ON events (received_at_ms)
    WHERE status = 'dead_letter';

CREATE INDEX IF NOT EXISTS idx_audit_logs_created
    ON audit_logs (created_at_ms);
```

---

## 5. Event Status State Machine

```mermaid
stateDiagram-v2
    [*] --> rejected : Signature Invalid (audit_rejected=true)
    [*] --> queued : Valid async_queue / discord_auto_defer
    [*] --> delivering_sync : Valid sync_passthrough

    delivering_sync --> delivered : Downstream 2xx (<2.5s)
    delivering_sync --> failed_sync : Downstream 4xx/5xx/Timeout

    queued --> delivering : Claimed by Worker (lease set)
    delivering --> delivered : Downstream 2xx
    delivering --> retry_scheduled : Retryable failure & attempt < max_attempts
    delivering --> dead_letter : attempt >= max_attempts OR non-retryable 4xx
    delivering --> queued : Crash recovery (locked_until_ms expired)

    retry_scheduled --> delivering : next_attempt_at_ms reached

    dead_letter --> delivering : Manual Replay (confirm_production=true)
    failed_sync --> delivering : Manual Replay (confirm_production=true)
```

*(Note: Manual replays targeting a local sandbox URL record a `delivery_attempts` row with `is_production_target=0` without falsely transitioning a `dead_letter` event to `delivered` in production.)*

---

## 6. Transaction Boundaries, Retention & Backup

1. **Ingestion Transaction (`BEGIN IMMEDIATE`):** Inserts one row into `events` and (if `raw_body` is valid UTF-8 text/JSON up to `64 KiB` indexed prefix) one redacted entry into `events_fts`. Binary payloads skip `events_fts` `payload_text` indexing while keeping `raw_body` intact in `events`.
2. **Retention Policy:** Background pruner runs hourly in small bounded batches (`DELETE FROM events WHERE id IN (SELECT id FROM events WHERE received_at_ms < ? AND status != 'dead_letter' LIMIT 500)`), syncing `events_fts` deletion, pruning expired `audit_logs` (`max(HOOKSPLIT_DLQ_RETENTION_DAYS, 90)` days), and executing `PRAGMA incremental_vacuum(200);` so pruning never holds a multi-second write lock. Dead-letter events retain a separate longer TTL (`HOOKSPLIT_DLQ_RETENTION_DAYS`, default `30` days) so uninvestigated failures are not wiped prematurely.
3. **Backup & Recovery:** `hooksplit db backup <output.db>` invokes Python's `sqlite3.Connection.backup(target, pages=250, sleep=0.05)`, producing a consistent single-file snapshot safe for S3/R2 upload while live webhook ingestion continues uninterrupted.
