# HookSplit — API & Interface Specifications (`API_SPECIFICATION.md`)

> **Status:** Stage One Interface Contract (Pre-Implementation)  
> **Governing Invariants:** `INV-01`, `INV-02`, `INV-05`, `INV-06`, `INV-09`, `INV-10`, `INV-11`

---

## 1. Authentication & Authorization Matrix

HookSplit supports two authentication mechanisms:
1. **Bearer API Tokens (`Authorization: Bearer hst_<32-byte-base62>`):** Used by REST clients, `hooksplit tap` WebSocket CLI, Prometheus scrapers, and remote CLI calls. Stored in `api_tokens` exclusively as SHA-256 hex digests.
2. **Signed Cookie Sessions (`hooksplit_session`):** Used exclusively by the browser Web Dashboard (`/ui/*`), paired with Argon2id password login (`POST /ui/login`), `HttpOnly; SameSite=Strict; Secure` attributes, and per-session Synchronizer CSRF tokens (`X-CSRF-Token` / `_csrf_token`) on all state-changing `POST/PUT/PATCH/DELETE` routes.

### Role Permissions
| Role | Endpoints CRUD & Secrets Write | Events Read & Search | Replay to Localhost | Replay to Production (`confirm_production`) | Open WebSocket Tap | Token Management | `/metrics` Scrape |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| `admin` | Yes (write-only secrets) | Yes | Yes | Yes | Yes | Yes | Yes |
| `operator` | Read-only (no secrets) | Yes | Yes | Yes | Yes | No | Yes |
| `tap` | No | Scoped | No | No | Scoped (`scoped_endpoint_ids`) | No | No |
| `mcp_local` | Read-only (no secrets) | Redacted | Yes (`localhost` only) | Blocked unless `HOOKSPLIT_MCP_ALLOW_PROD_REPLAY=true` | No | No | No |
| `metrics` | No | No | No | No | No | No | Yes |

---

## 2. Public Webhook Ingestion Endpoints (Unauthenticated Edge, Provider-Verified)

### `GET /in/{slug}` — Provider Verification Handshake
- **Purpose:** Answers `GET` setup challenges (specifically Meta WhatsApp Cloud API `hub.mode=subscribe`, `hub.verify_token`, `hub.challenge`).
- **Responses:**
  - `200 OK` (`Content-Type: text/plain; charset=utf-8`, `X-Content-Type-Options: nosniff`): Raw `hub.challenge` string when `provider == "whatsapp"` and `hub.verify_token` matches via `hmac.compare_digest`.
  - `403 Forbidden`: Invalid `hub.verify_token`.
  - `404 Not Found`: Unknown or disabled `{slug}`.
  - `405 Method Not Allowed`: Endpoint provider does not accept `GET` handshakes.

### `POST /in/{slug}` (also `PUT`, `PATCH` for `generic` endpoints) — Inbound Event Ingestion
- **Guards:**
  - Enforces per-endpoint token-bucket rate limit (`rate_limit_rps`; returns `429 Too Many Requests` with `Retry-After: 1`).
  - Streams ASGI body chunks enforcing `HOOKSPLIT_MAX_BODY_BYTES` (returns `413 Content Too Large` immediately on overflow) and `HOOKSPLIT_MAX_HEADER_BYTES` (`431 Request Header Fields Too Large`).
- **Responses by Mode:**
  - **Setup Handshake (`slack` `url_verification`, `discord` `type: 1` `PING`):**
    - `200 OK` (`application/json`): `{"challenge": "..."}` (Slack) or `{"type": 1}` (Discord) *only after* cryptographic signature validation succeeds.
  - **`async_queue`:**
    - `200 OK` (`application/json`): `{"received": true, "event_id": "evt_01J..."}` (committed to SQLite WAL first).
  - **`discord_auto_defer`:**
    - `200 OK` (`application/json`): `{"type": 5}` (`DEFERRED_CHANNEL_MESSAGE_WITH_SOURCE`, committed to SQLite WAL first).
  - **`sync_passthrough`:**
    - Streams exact status code, `Content-Type`, and body returned by downstream target within `timeout_ms` (`<=2500 ms` for Discord), or `502 Bad Gateway` / `504 Gateway Timeout` on downstream failure.
  - **Verification & Storage Failures:**
    - `401 Unauthorized`: Invalid or missing signature / expired timestamp window when `reject_invalid_sig == 1`.
    - `503 Service Unavailable`: SQLite write error or disk full (instructs provider to retry).

---

## 3. Authenticated REST API (`/api/v1`)

All `/api/v1/*` responses return `Content-Type: application/json` and use standard error envelopes:

```json
{
  "error": {
    "code": "signature_secret_required",
    "message": "Stripe endpoints require signing_secret starting with whsec_ or non-empty secret.",
    "request_id": "req_01J..."
  }
}
```

### 3.1 Endpoints Management
- `POST /api/v1/endpoints` (`admin`): Create endpoint.
  - **Request Body:**
    ```json
    {
      "slug": "stripe-prod",
      "name": "Stripe Billing Production",
      "provider": "stripe",
      "delivery_mode": "async_queue",
      "target_url": "https://api.example.com/webhooks/stripe",
      "secrets": {
        "signing_secret": "whsec_...",
        "verify_token": null,
        "public_key_hex": null,
        "downstream_signing_secret": null
      },
      "reject_invalid_sig": true,
      "max_attempts": 8,
      "timeout_ms": 10000,
      "concurrency_limit": 5,
      "retry_on_4xx": false,
      "rate_limit_rps": 100,
      "redact_headers": ["authorization", "cookie"],
      "redact_json_paths": ["customer.tax_id"]
    }
    ```
  - **Response (`201 Created`):** Endpoint metadata with `"secrets_configured": ["signing_secret"]` (raw secret values are NEVER returned).
- `GET /api/v1/endpoints` (`admin`, `operator`, `mcp_local`): List endpoints + queue/DLQ counts + circuit state.
- `GET /api/v1/endpoints/{slug}`: Fetch single endpoint details (secrets masked).
- `PATCH /api/v1/endpoints/{slug}` (`admin`): Update target URL, retry policy, enable/disable toggle, or rotate secrets.
- `DELETE /api/v1/endpoints/{slug}` (`admin`): Delete endpoint (requires `?purge_events=true` if historical events exist, otherwise `409 Conflict`).

### 3.2 Events, Search & Replay
- `GET /api/v1/events`: Cursor-paginated event list.
  - Query params: `endpoint_slug`, `status`, `provider_event_type`, `provider_event_id`, `signature_valid`, `q` (FTS5 search query), `since_ms`, `until_ms`, `cursor`, `limit` (`1..100`, default `25`).
- `GET /api/v1/events/{event_id}`: Event metadata, redacted headers, UTF-8 preview (if valid text) or hex/size indicator, and `delivery_attempts` list.
- `GET /api/v1/events/{event_id}/raw` (`admin`, `operator`): Returns raw request bytes (`application/octet-stream`, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`).
- `POST /api/v1/events/{event_id}/replay`:
  - **Request Body:**
    ```json
    {
      "destination": "production",
      "custom_url": null,
      "confirm_production": true
    }
    ```
    *(Or `{"destination": "custom_local", "custom_url": "http://127.0.0.1:8000/webhook", "confirm_production": false}` when running locally.)*
  - **Validation:** Rejects `"destination": "production"` with `400 confirmation_required` unless `"confirm_production": true` (`INV-06`). Rejects `"custom_url"` on remote servers unless loopback/allowlisted per SSRF policy.
- `POST /api/v1/endpoints/{slug}/replay-dlq` (`admin`): Batch-enqueue all `dead_letter` events for `{slug}` (requires `"confirm_production": true` and `max_events` cap, default `100`).

### 3.3 WebSocket Live Tap Protocol
- `WSS /api/v1/tap/stream?endpoints=whatsapp-prod,stripe-prod`
  - **Auth:** `Authorization: Bearer hst_...` (`tap`, `operator`, or `admin` role).
  - **Client -> Server Filter Registration Frame:**
    ```json
    {
      "type": "subscribe",
      "endpoints": ["whatsapp-prod"],
      "header_filters": {"x-github-event": "push"},
      "json_path_equals": {"entry.0.changes.0.value.messages.0.from": "8801700000000"}
    }
    ```
  - **Server -> Client Event Frame:**
    ```json
    {
      "type": "event",
      "event_id": "evt_01J...",
      "endpoint_slug": "whatsapp-prod",
      "provider": "whatsapp",
      "http_method": "POST",
      "query_string": "",
      "headers": [["content-type", "application/json"], ["x-hub-signature-256", "sha256=..."]],
      "raw_body_b64": "eyJvYmplY3QiOi...",
      "signature_valid": 1,
      "received_at_ms": 1797444000123
    }
    ```
  - **Client -> Server Local Telemetry Frame (Informational Only):**
    ```json
    {
      "type": "local_result",
      "event_id": "evt_01J...",
      "local_status": 200,
      "duration_ms": 34
    }
    ```

### 3.4 Operational & Token Endpoints
- `POST /api/v1/tokens` (`admin`): Issue scoped bearer token (raw token returned once on `201 Created`).
- `GET /api/v1/tokens` (`admin`): List active/revoked token prefixes and roles.
- `DELETE /api/v1/tokens/{token_id}` (`admin`): Revoke token immediately.
- `GET /healthz`: Liveness probe (`200 OK`).
- `GET /readyz`: SQLite writer & disk readiness (`200 OK` / `503`).
- `GET /metrics`: Prometheus exposition format (`metrics` or `admin` Bearer token).

---

## 4. CLI Command Specification (`hooksplit`)

```text
hooksplit serve [--host 127.0.0.1] [--port 8787] [--db ./hooksplit.db] [--config hooksplit.toml]
hooksplit init-admin                     # Interactive prompt generating Argon2id hash & Fernet secret key
hooksplit endpoint create --slug <slug> --provider <p> --target <url> [--delivery-mode async_queue]
hooksplit endpoint list [--server <url>]
hooksplit endpoint pause <slug> | resume <slug> | delete <slug>
hooksplit events list [--endpoint <slug>] [--status dead_letter] [--search <fts_query>] [--since <time>] [--until <time>] [--limit 25]
hooksplit events inspect <event_id> [--raw]
hooksplit replay <event_id> --to-local http://127.0.0.1:8000/webhook
hooksplit replay <event_id> --to-production --confirm-production
hooksplit tap <slug> --to http://127.0.0.1:8000/webhook [--server https://hooks.example.com] [--where <path=val>]
hooksplit trigger <provider>:<fixture> --to http://127.0.0.1:8787/in/<slug> [--secret <sec>] [--malformed-sig]
hooksplit token create --name <label> --role <admin|operator|tap|metrics|mcp_local> [--endpoints <slugs>]
hooksplit token revoke <token_id>
hooksplit db migrate | backup <dest_file.db> | prune [--dry-run]
hooksplit mcp [--server http://127.0.0.1:8787]
```

`events list` filters by receipt time, including both bounds, with `--db` or `--server`.
Use an ISO-8601 UTC timestamp (`2026-12-01T00:00:00Z`) or an integer number of seconds,
minutes, hours or days ago (`30s`, `15m`, `24h`, `7d`). For example, `--since 7d --until 1h`
selects events received between seven days ago and one hour ago.

---

## 5. Configuration Environment Variables

| Variable | Default | Description |
|---|---|---|
| `HOOKSPLIT_HOST` | `127.0.0.1` | Bind interface (`0.0.0.0` requires explicit auth vars per `INV-10`). |
| `HOOKSPLIT_PORT` | `8787` | HTTP listen port. |
| `HOOKSPLIT_DB_PATH` | `./hooksplit.db` | Local SQLite database file path. |
| `HOOKSPLIT_SECRET_KEY` | *(Required on non-loopback)* | Base64 32-byte Fernet master key encrypting endpoint secrets & signing UI sessions. |
| `HOOKSPLIT_ADMIN_PASSWORD_HASH` | *(Required on non-loopback if no `ADMIN_TOKEN`)* | Argon2id password hash for `/ui` login. |
| `HOOKSPLIT_ADMIN_TOKEN` | `None` | Optional bootstrap `admin` bearer token (`hst_...`). |
| `HOOKSPLIT_SQLITE_SYNCHRONOUS` | `FULL` | `FULL` (power-loss durable) or `NORMAL`. |
| `HOOKSPLIT_MAX_BODY_BYTES` | `5242880` | Max inbound payload size (5 MiB). |
| `HOOKSPLIT_MAX_HEADER_BYTES` | `32768` | Max total inbound HTTP header bytes (32 KiB). |
| `HOOKSPLIT_ALLOW_PRIVATE_TARGETS` | `""` | Comma-separated private CIDR/host allowlist (e.g. `bot-app:8000,172.18.0.0/16`). |
| `HOOKSPLIT_RETENTION_DAYS` | `14` | TTL for delivered/rejected events. |
| `HOOKSPLIT_DLQ_RETENTION_DAYS` | `30` | TTL for `dead_letter` events. |
| `HOOKSPLIT_MCP_ALLOW_PROD_REPLAY` | `false` | Must remain `false` unless operator explicitly permits MCP production replay. |
| `HOOKSPLIT_LOG_FORMAT` | `json` | `json` or `console`. |

---

## 6. MCP Server Tool Contracts (`hooksplit mcp`)

Runs over `stdio` using `mcp>=2,<3`. Authenticates to local or remote HookSplit via a `mcp_local`-role token (or read-only direct SQLite access for local inspection). All outputs enforce `INV-09` secret/header redaction:

1. `list_endpoints()` *(Read-only)*: Returns active slugs, providers, delivery modes, circuit states, and `dead_letter` counts.
2. `list_failed_events(endpoint_slug: str | None = None, limit: int = 20)` *(Read-only)*: Lists recent `dead_letter` and `failed_sync` events with HTTP error codes, failure reasons, and timestamps.
3. `inspect_event(event_id: str)` *(Read-only)*: Returns redacted headers, redacted UTF-8 payload preview (capped at `32 KiB`), signature verification status, and delivery attempt response excerpts.
4. `replay_event_to_localhost(event_id: str, local_url: str)` *(Local loopback execution only)*: Fetches the stored event and posts its exact raw bytes + provider headers directly from the local MCP process to `http://127.0.0.1:<port>/...` (strictly rejecting any non-loopback `local_url`), returning the local server's HTTP status, latency, and response body excerpt so the AI coding assistant can verify its fix without touching production.
5. `trigger_test_fixture(provider: str, event_type: str, local_url: str, signing_secret: str = "test_secret")` *(Local loopback execution only)*: Sends a freshly signed vendor-accurate webhook fixture to `http://127.0.0.1:<port>/...` and returns the handler response.
