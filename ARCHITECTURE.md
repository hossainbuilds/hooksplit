# HookSplit — System Architecture (`ARCHITECTURE.md`)

> **Status:** Stage One Architecture Baseline (Pre-Implementation)  
> **Governing Invariants:** [`DESIGN_INVARIANTS.md`](file:///d:/Uncensored-dev/hooksplit/DESIGN_INVARIANTS.md)

---

## 1. High-Level System Architecture

HookSplit runs as a single self-contained Python `asyncio` process (`uvicorn` serving a `Starlette` ASGI application) paired with an embedded SQLite 3 WAL database and a dedicated single-thread storage writer.

```mermaid
flowchart TB
    subgraph External["External Senders"]
        WH["Webhook Providers (Stripe, GitHub, WhatsApp, Discord, Telegram, Shopify, Slack, Generic)"]
    end

    subgraph Gateway["HookSplit Server Process (Starlette ASGI + Uvicorn)"]
        ING["Raw-Byte Ingestion Layer (/in/{slug})"]
        PROV["Provider Adapter Registry (Handshakes, HMAC, Ed25519)"]
        WRITER["Single-Thread SQLite Writer Executor"]
        READER["Read-Only SQLite Connection Pool"]
        SCHED["Async Delivery Scheduler & Retry Worker"]
        CB["Per-Endpoint Circuit Breaker"]
        NET["SafeNetworkBackend (Socket-Level SSRF Guard)"]
        TAPHUB["WebSocket Tap Multiplexer (/api/v1/tap/stream)"]
        API["Admin REST API (/api/v1/*) & Metrics (/metrics)"]
        WEBUI["Web Inspector UI (Jinja2 + Local HTMX)"]
        PRUNE["TTL Retention & WAL Checkpoint Worker"]
    end

    subgraph Storage["Local Persistent Volume"]
        SQLITE[("SQLite 3 Database (WAL + FTS5 + Encrypted Secrets)")]
    end

    subgraph Targets["Production Infrastructure"]
        PROD["Primary Production Backend(s)"]
    end

    subgraph DevEnv["Developer Workstation"]
        CLI["hooksplit tap / replay / trigger CLI"]
        LOCAL["Local Dev App (http://localhost:8000)"]
        MCP["hooksplit mcp (stdio MCP Server)"]
        AGENT["AI Coding Client (Claude Code / Cursor / Gemini)"]
    end

    WH -->|"GET Challenge / POST Raw Bytes"| ING
    ING --> PROV
    ING -->|"Commit Raw Event"| WRITER
    WRITER --> SQLITE
    SQLITE --> READER
    ING -.->|"Non-blocking Publish"| TAPHUB
    ING -->|"Sync Passthrough (<2.5s, Discord)"| NET
    SCHED -->|"Claim Due Deliveries"| WRITER
    SCHED --> CB --> NET -->|"HTTP POST (No Redirects)"| PROD
    TAPHUB <-->|"Outbound WSS (Bearer Tap Token)"| CLI
    CLI -->|"X-HookSplit-Tap: true"| LOCAL
    AGENT <-->|"stdio"| MCP
    MCP -->|"Inspect & Local-Only Replay"| API
    MCP -->|"Local Replay"| LOCAL
    API --> READER
    API --> WRITER
    WEBUI --> READER
    WEBUI --> WRITER
    PRUNE --> WRITER
```

---

## 2. Component Responsibilities

| Component | Module Path | Core Responsibility |
|---|---|---|
| **Configuration & Bootstrap** | `hooksplit.config` | Loads env vars / TOML config, validates startup fail-closed security (`INV-10`), initializes master encryption key. |
| **Cryptographic Primitives** | `hooksplit.crypto` | Fernet encryption/decryption for endpoint secrets at rest, Argon2id admin password verification, SHA-256 hashed API/tap tokens, `hmac.compare_digest` wrappers. |
| **Storage Engine** | `hooksplit.storage` | Versioned SQLite migrations, `SingleThreadSQLiteWriter`, read-only pool, FTS5 payload search index, online `backup()` helper. |
| **Provider Adapters** | `hooksplit.providers` | Pure deterministic verification (`verify`), setup challenge handling (`handle_handshake`), external event ID extraction, and signed test fixture generation. |
| **SSRF-Safe Network Layer** | `hooksplit.network` | Custom `httpcore.AsyncNetworkBackend` enforcing single-resolution IP validation (IPv4 + IPv6 + IPv4-mapped IPv6), direct IP socket connect with preserved TLS SNI, `follow_redirects=False`, and bounded response reading. |
| **Ingestion & Delivery Engine** | `hooksplit.engine` | Raw-byte `/in/{slug}` ASGI handler, `async_queue` / `sync_passthrough` / `discord_auto_defer` execution paths, exponential backoff + full jitter retry loop, circuit breaker, DLQ transitions, and retention pruner. |
| **Local Dev Tap** | `hooksplit.tap` | Server-side bounded pub/sub WebSocket hub with header/JSON-path filters; client-side `hooksplit tap` daemon forwarding mirrored payloads to `localhost` and reporting local telemetry. |
| **Admin API & Observability** | `hooksplit.api` | Authenticated `/api/v1/*` JSON endpoints, replay orchestration, `/healthz`, `/readyz`, `/metrics` (Prometheus text format), and structured JSON logging. |
| **Web Dashboard** | `hooksplit.ui` | Session-authenticated server-rendered HTML inspector (`Jinja2` + self-hosted `HTMX`), CSRF tokens, strict CSP, header/payload viewer, and guarded replay controls. |
| **CLI** | `hooksplit.cli` | Unified `hooksplit` entry point (`serve`, `endpoint`, `events`, `replay`, `tap`, `trigger`, `token`, `db`, `mcp`). |
| **MCP Server** | `hooksplit.mcp_server` | `stdio` Model Context Protocol server providing redacted event inspection, failure diagnosis, fixture triggering, and localhost-locked replay tools. |

---

## 3. End-to-End Lifecycles

### 3.1 Request, Verification & Persistence Lifecycle (`async_queue` Mode)

```mermaid
sequenceDiagram
    participant P as Webhook Provider
    participant I as Ingest ASGI (/in/{slug})
    participant V as ProviderAdapter
    participant S as SQLite Single-Writer
    participant T as Tap Hub
    participant W as Delivery Worker
    participant B as Production Backend

    P->>I: HTTP GET or POST (Chunked Raw Stream)
    I->>I: Enforce MAX_BODY_BYTES & Header Limits (413 if exceeded)
    I->>S: Lookup active endpoint config (cached + decrypted secrets)
    alt Endpoint missing or disabled
        I-->>P: 404 Not Found
    end
    I->>V: handle_handshake(method, query, headers, raw_body)
    alt Setup Handshake (Meta hub.challenge / Slack url_verification / Discord PING)
        alt Invalid handshake signature/token
            I-->>P: 401 Unauthorized / 403 Forbidden
        else Valid handshake
            I-->>P: 200 OK (Provider-exact challenge payload)
        end
    else Standard Event Delivery
        I->>V: verify(headers, raw_body, endpoint_secrets)
        alt Signature Invalid & endpoint.reject_invalid_signatures == true
            I->>S: Persist rejected audit record (optional toggle, bounded)
            I-->>P: 401 Unauthorized
        else Signature Valid (or store_unverified audit mode)
            I->>S: BEGIN IMMEDIATE -> INSERT event + queued delivery -> COMMIT (fsync)
            alt SQLite write fails / disk full
                I-->>P: 503 Service Unavailable (Provider retries later)
            else Committed
                I-->>P: 200 OK {"received": true, "event_id": "evt_..."}
                I-)T: Publish immutable event snapshot to matching tap subscribers
                I-)W: Wake async delivery scheduler (asyncio.Event)
                W->>B: POST raw_body + preserved/forwarded headers via SafeNetworkBackend
                B-->>W: 200 OK
                W->>S: UPDATE delivery & event status = 'delivered'
            end
        end
    end
```

### 3.2 Synchronous Interaction Lifecycle (`sync_passthrough` & `discord_auto_defer`)
1. **Discord `type: 1` (`PING`):** Verified against `X-Signature-Ed25519` over `timestamp + raw_body` (`timestamp` freshness enforced). Invalid signatures immediately return `401 Unauthorized` (satisfying Discord's automated security scanner). Valid `PING` returns `200 OK` `{"type": 1}`.
2. **`sync_passthrough` (`type >= 2`):** After Ed25519 verification passes, the raw event is persisted with status `delivering_sync`, then forwarded synchronously via `SafeNetworkBackend` with a strict `2.5s` timeout.
   - If the downstream bot responds within `2.5s`, HookSplit streams its exact HTTP status, `Content-Type`, and body back to Discord, records the attempt (`delivered` on `2xx`, `failed_sync` on `4xx/5xx`), and mirrors a read-only copy to `hooksplit tap`.
   - If the downstream bot times out or connection refuses, HookSplit records the failure (`failed_sync` — synchronous interactions cannot be retried 5 minutes later because Discord's 3-second interaction token window has expired, unless the user manually replays to a local debugger) and returns `502 Bad Gateway`.
3. **`discord_auto_defer`:** For non-autocomplete interactions (`type` in `{2, 3, 5}`), HookSplit commits the event to `async_queue`, immediately returns `200 OK` `{"type": 5}` to Discord in `<15 ms`, and delivers the payload asynchronously to the bot worker (which uses the payload's `token` to `PATCH` the deferred Discord message).

### 3.3 Delivery, Retry & Circuit-Breaker Lifecycle
- **Worker Claiming:** Background worker claims up to `N` due deliveries (`status IN ('queued', 'retry_scheduled') AND next_attempt_at <= now`) atomically via `UPDATE ... RETURNING` inside the single-writer executor, setting `status = 'delivering'` and an visibility lease (`locked_until = now + timeout + 15s`) so crashed in-flight tasks recover cleanly on process restart.
- **Retry Backoff Formula:** Exponential backoff with full jitter:
  - Base schedule (default `max_attempts = 8`): ceiling delays of `5s`, `15s`, `45s`, `2m`, `5m`, `15m`, `45m`, `2h`.
  - If the downstream target returns `429 Too Many Requests` or `503 Service Unavailable` with a valid `Retry-After` header (seconds or HTTP-date), `next_attempt_at` honors `min(parsed_retry_after, max_retry_delay_seconds)`.
  - Non-retryable client rejections Policy: By default, `408`, `425`, `429`, and `5xx` (plus network/timeout errors) retry automatically. Other `4xx` responses (e.g., `400`, `404`, `422` caused by a bug deployed to the user's handler!) ALSO retry or promote directly to `dead_letter` based on per-endpoint `retry_on_4xx` configuration (default `retry_on_4xx = false` -> immediate promotion to `dead_letter` so broken payloads are preserved for 1-click replay once the developer deploys a fix, without spamming `400` requests).
- **Per-Endpoint Circuit Breaker:**
  - States: `closed` -> `open` (after `K` consecutive network/`5xx` failures, default `10`) -> `half_open` (after cooldown `60s`, allows `1` probe delivery). While `open`, new inbound webhooks are still **captured and persisted durably** in SQLite (`queued` delayed until `circuit_open_until`), protecting a struggling downstream server from retry storms while losing zero events.

### 3.4 Dead-Letter & Safe Replay Lifecycle
- **Dead-Letter Promotion:** When `attempt_count >= max_attempts` (or on terminal `4xx` when `retry_on_4xx=false`), the event transitions to `dead_letter` with `dead_letter_reason` and `last_error` populated.
- **Replay Execution:**
  - Creates a **new** `delivery_attempts` record linked to the immutable `events.id` with `attempt_kind = 'manual_replay'`.
  - **Target Modes:**
    - `custom_local`: Replays solely to a loopback developer URL (`http://127.0.0.1:PORT/...`). Does **not** touch production status unless explicitly marked resolved.
    - `production`: Replays to the endpoint's configured `target_url`. Requires explicit `"confirm_production": true` / `--confirm-production` (`INV-06`). Upon `2xx`, transitions `events.status` from `dead_letter` to `delivered`.
  - **Headers on Replay:** Preserves exact original raw body bytes and original provider headers (`X-GitHub-Delivery`, `Stripe-Signature`, etc.), appends `X-HookSplit-Replay: true` and `X-HookSplit-Event-Id`, and optionally generates a fresh `X-HookSplit-Signature` (HMAC-SHA256 with downstream signing secret) because time-windowed upstream headers like `Stripe-Signature` (`300s` tolerance) will have expired during long outages.

### 3.5 Local Development Tap Architecture (`hooksplit tap`)
1. Operator generates a scoped `tap`-role API token (`hooksplit token create --role tap --endpoints whatsapp-prod`).
2. Developer runs `hooksplit tap whatsapp-prod --server https://hooks.example.com --to http://localhost:8000/webhook --filter-header "X-GitHub-Event=push"` on their workstation.
3. CLI connects via `WSS` with `Authorization: Bearer hst_...`. Server authenticates token, registers an in-memory bounded `asyncio.Queue(maxsize=256)` subscriber with filter predicates.
4. When a matching event arrives at `/in/whatsapp-prod`, the server serializes a base64-encoded raw-byte frame (`event_id`, `method`, `path`, `query_string`, `headers`, `raw_body_b64`, `verified`) to the queue.
5. Local CLI decodes the exact `raw_body` bytes, injects `X-HookSplit-Tap: true`, posts to `http://localhost:8000/webhook`, prints a live terminal trace (`[12:04:09] POST /webhook <- whatsapp (2.1 KB, verified) -> Local 200 OK in 38ms`), and sends a lightweight telemetry ACK frame back to the server without mutating any SQLite delivery state (`INV-05`).

---

## 4. Provider Adapter Architecture

Every provider implements a strict stateless Python `Protocol`:

```python
class ProviderAdapter(Protocol):
    name: str

    def handle_handshake(
        self,
        method: str,
        query_params: Mapping[str, str],
        headers: Mapping[str, str],
        raw_body: bytes,
        secrets: EndpointSecrets,
    ) -> HandshakeDecision | None: ...

    def verify(
        self,
        headers: Mapping[str, str],
        raw_body: bytes,
        secrets: EndpointSecrets,
        now_epoch: int,
    ) -> VerificationResult: ...

    def extract_metadata(
        self,
        headers: Mapping[str, str],
        raw_body: bytes,
    ) -> ProviderEventMetadata: ...

    def build_fixture(
        self,
        event_type: str,
        secrets: EndpointSecrets,
        overrides: Mapping[str, Any] | None = None,
    ) -> SignedFixtureRequest: ...
```

Adding a community provider requires implementing one module under `src/hooksplit/providers/` plus one byte-level test suite under `tests/unit/providers/`—zero edits to the storage or delivery engines.

---

## 5. Logging, Observability, Configuration & Upgrades

- **Logging:** Structured JSON (or human-readable console in `--dev` mode) to `stdout`. Logger filter strips sensitive header keys and redacts `hst_...` / `whsec_...` token patterns (`INV-09`).
- **Diagnostics Endpoints:**
  - `GET /healthz`: Unauthenticated liveness probe (`200 OK` `{"status": "ok"}`).
  - `GET /readyz`: Checks SQLite writer thread responsiveness and disk writable check (`200 OK` or `503`).
  - `GET /metrics`: Authenticated (Bearer metrics/admin token) Prometheus text metrics (`hooksplit_events_ingested_total`, `hooksplit_signature_failures_total`, `hooksplit_deliveries_total`, `hooksplit_delivery_duration_seconds`, `hooksplit_queue_depth`, `hooksplit_dead_letter_depth`, `hooksplit_active_taps`).
- **Configuration Precedence:** CLI flags > `HOOKSPLIT_*` environment variables > optional `hooksplit.toml` file > safe defaults.
- **Upgrade & Schema Migration Strategy:** Ordered integer SQL migrations (`0001_initial.sql`, `0002_...`) tracked in `schema_migrations` table. On startup, before accepting HTTP traffic, if pending migrations exist, HookSplit automatically creates a timestamped `.bak` snapshot via `sqlite3.Connection.backup()` and applies each migration inside an exclusive transaction (`BEGIN EXCLUSIVE`), aborting cleanly on failure so upgrades across releases remain zero-data-loss and backward-compatible.
