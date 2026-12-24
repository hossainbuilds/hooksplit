# HookSplit

<!-- mcp-name: io.github.hossainbuilds/hooksplit -->

**Self-hosted inbound webhook gateway backed by embedded SQLite WAL.**  
Receive, cryptographically verify on raw bytes, durably persist before returning `2xx`, retry with exponential backoff + circuit breaking + dead-letter queue, inspect via a self-hosted Web UI or MCP server, and mirror live webhooks to `localhost` without changing provider callback URLs.

[![PyPI version](https://img.shields.io/pypi/v/hooksplit.svg)](https://pypi.org/project/hooksplit/)
[![CI](https://github.com/hossainbuilds/hooksplit/actions/workflows/ci.yml/badge.svg)](https://github.com/hossainbuilds/hooksplit/actions/workflows/ci.yml)
[![Docker Image](https://github.com/hossainbuilds/hooksplit/actions/workflows/docker.yml/badge.svg)](https://github.com/hossainbuilds/hooksplit/actions/workflows/docker.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](./pyproject.toml)

---

## Why HookSplit Exists

Third-party webhook integrations fail in three predictable ways:

1. **Single-URL Lock-In:** Meta WhatsApp Cloud API, Telegram Bot API, and Discord Interactions bind to **one** callback URL. Pointing that URL at `ngrok` breaks production; leaving it on production blinds `localhost` debugging. `hooksplit tap` mirrors filtered live webhooks over an authenticated outbound WebSocket to `http://127.0.0.1:PORT` while production keeps running untouched.
2. **Silent Event Loss During Deploys & Outages:** When your app restarts or throws a transient `502`/`500`, fire-and-forget webhooks vanish or retry unpredictably. HookSplit verifies signatures on unmodified raw bytes, `fsync`s the event to SQLite (`WAL` mode + `FTS5`) **before** acknowledging `200 OK`, and forwards asynchronously with jittered exponential backoff, `Retry-After` handling, circuit breaking, and guarded Dead-Letter Queue (DLQ) replay.
3. **Heavy Infrastructure Overhead in Existing Gateways:** Open-source webhook gateways typically require PostgreSQL + Redis + separate worker fleets consuming `1–2 GB` of idle RAM, or carry source-available licensing restrictions. HookSplit runs as **one Python process / one ~55 MiB container** with **one SQLite file** under the **MIT License**.

---

## HookSplit vs. ngrok / webhook.site / Hookdeck

| Capability | **HookSplit (MIT)** | **ngrok** | **webhook.site** | **Hookdeck** |
|---|---|---|---|---|
| Self-hosted, single container (`~55 MiB` RAM) | Yes (SQLite WAL) | Tunnel agent only | Paid enterprise | Cloud SaaS |
| Keep production live while mirroring to `localhost` | Yes (`hooksplit tap`) | Replaces callback URL | Manual forward | Paid plan |
| Raw-byte signature verify (8 providers) | Built-in | No | No | Yes |
| Durable queue, retries, circuit breaker & DLQ | Built-in | No | No | Yes |
| Offline signed webhook simulator (`trigger`) | Built-in (22 fixtures) | No | No | No |
| Localhost-locked MCP server for AI debugging | Built-in (`hooksplit mcp`) | No | No | No |

---

## System Architecture

```mermaid
flowchart LR
    P["Webhook Providers<br/>(Stripe, GitHub, WhatsApp,<br/>Discord, Telegram, Shopify, Slack)"] -->|"HTTPS /in/{slug}<br/>Raw Bytes"| IN["Raw-Byte Ingestion<br/>& Crypto Verifier"]
    IN -->|"1. Durable Commit<br/>(SQLite WAL + FTS5)"| DB[("SQLite 3 WAL<br/>Single-Writer + Read Pool")]
    IN -.->|"2. Non-Blocking Fan-Out<br/>(Read-Only Snapshot)"| TAP["WebSocket Tap Hub<br/>/api/v1/tap/stream"]
    DB -->|"Async Lease Claim<br/>+ Circuit Breaker"| W["SafeDeliveryClient<br/>(Socket-Level SSRF Guard)"]
    W -->|"Retries / Backoff / DLQ"| PROD["Production Backend"]
    TAP ==>|"Outbound WSS<br/>Bearer Auth"| CLI["hooksplit tap<br/>(Developer Laptop)"]
    CLI -->|"X-HookSplit-Tap: true"| LOC["http://127.0.0.1:8000"]
    DB <--> UI["Web Inspector (/ui)<br/>Jinja2 + Local HTMX"]
    DB <--> MCP["hooksplit mcp<br/>(stdio MCP Server)"]
```

---

## Supported Providers & Protocol Capabilities

| Provider | Verification Scheme | Protocol Handshakes & Special Modes |
|---|---|---|
| **`stripe`** | `Stripe-Signature` (`t=...,v1=<hex>`) HMAC-SHA256 + multi-`v1` secret rotation + `±300s` replay window | Async queue + event `id` / `type` indexing |
| **`github`** | `X-Hub-Signature-256` (`sha256=<hex>`) HMAC-SHA256 | `X-GitHub-Delivery` + `X-GitHub-Event` indexing |
| **`whatsapp`** | `X-Hub-Signature-256` (`sha256=<hex>`) Meta App Secret HMAC-SHA256 | Inline `GET ?hub.mode=subscribe&hub.challenge=...` constant-time responder (`nosniff` + `CSP`) |
| **`discord`** | `X-Signature-Ed25519` (`Ed25519` over `timestamp + raw_body`) + `±300s` window | Signed `type: 1` `PING` responder (rejects negative probes with `401`), `<2.5s` `sync_passthrough`, and `discord_auto_defer` (`{"type": 5}` + sync autocomplete) |
| **`telegram`** | `X-Telegram-Bot-Api-Secret-Token` constant-time verification | `update_id` & message/callback metadata extraction |
| **`shopify`** | `X-Shopify-Hmac-Sha256` **Base64** 32-byte HMAC-SHA256 | `X-Shopify-Webhook-Id` & `X-Shopify-Topic` indexing |
| **`slack`** | `X-Slack-Signature` (`v0=<hex>` over `v0:{ts}:{raw_body}`) + `±300s` window | Cryptographically verified `url_verification` responder + JSON & URL-encoded slash-command metadata |
| **`generic`** | Optional `X-Webhook-Signature` (`sha256=<hex>` or raw hex) HMAC-SHA256 | Accepts `POST`, `PUT`, `PATCH` for custom internal/SaaS webhooks |

---

## 30-Second Quickstart

### Option A: Python (`pip`)

```bash
pip install hooksplit
# Optional: include Model Context Protocol (MCP) server support for Claude Desktop / Cursor / Codex
pip install "hooksplit[mcp]"
```

### Option B: Docker (`ghcr.io`)

```bash
docker run -d --name hooksplit \
  -p 127.0.0.1:8787:8787 \
  -v hooksplit_data:/data \
  -e HOOKSPLIT_SECRET_KEY="$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')" \
  -e HOOKSPLIT_ADMIN_TOKEN="hst_replace_with_32_char_random_token" \
  ghcr.io/hossainbuilds/hooksplit:0.1.0
```

> See [`demo.tape`](./demo.tape) for a reproducible 15-second end-to-end VHS terminal demo covering `serve`, `endpoint create`, `trigger`, `events list`, `replay`, `tap`, and `mcp`.

### 2. Start the Gateway Locally & Register an Endpoint

```bash
# Terminal 1: Start HookSplit on 127.0.0.1:8787 (auto-migrates SQLite WAL schema)
hooksplit serve --db ./hooksplit.db

# Terminal 2: Create a verified Stripe endpoint (secret encrypted at rest via Fernet)
export STRIPE_WEBHOOK_SECRET="whsec_dev_secret_123"
hooksplit endpoint create \
  --slug stripe-main \
  --provider stripe \
  --target https://api.example.com/webhooks/stripe \
  --signing-secret-env STRIPE_WEBHOOK_SECRET \
  --db ./hooksplit.db
```

### 3. Simulate Signed Webhooks Offline (`hooksplit trigger`)

Test your signature verification and payload handlers without touching external dashboards:

```bash
# List all 22 built-in fixtures across all 8 providers
hooksplit trigger --list

# Send a validly signed Stripe webhook with a custom JSON override
hooksplit trigger stripe:payment_intent.succeeded \
  --to http://127.0.0.1:8787/in/stripe-main \
  --secret "$STRIPE_WEBHOOK_SECRET" \
  --override data.object.amount=14900

# Chaos flags: verify your 401 and replay-window defenses
hooksplit trigger stripe:payment_intent.succeeded \
  --to http://127.0.0.1:8787/in/stripe-main \
  --secret "$STRIPE_WEBHOOK_SECRET" \
  --malformed-sig
```

### 4. Split Live Webhooks to `localhost` (`hooksplit tap`)

Mirror live events from a remote HookSplit gateway to your laptop over an authenticated outbound WebSocket (`WSS`)—zero inbound firewall ports, zero `ngrok`, zero risk to production state (`localhost` `500` errors never affect production retries):

```bash
# Mint a least-privilege tap token scoped exclusively to one endpoint (by slug or ID)
hooksplit token create --name laptop-tap --role tap --endpoints stripe-main

# Stream matching live webhooks to your local dev server
export HOOKSPLIT_TOKEN="hst_..."
hooksplit tap stripe-main \
  --server https://hooks.yourdomain.com \
  --to http://127.0.0.1:8000/webhooks/stripe \
  --where type=payment_intent.succeeded
```

Every mirrored request carries `X-HookSplit-Tap: true` so local handlers can suppress non-idempotent side effects if desired.

---

## Web Inspector Dashboard (`/ui`)

Navigate to `http://127.0.0.1:8787/ui` (or `https://hooks.yourdomain.com/ui`):

- **Zero External CDNs:** Server-rendered auto-escaped `Jinja2` + bundled local `htmx 2.0.4` + self-hosted `app.css` under strict `Content-Security-Policy: default-src 'self'`.
- **Full-Text Payload Search:** Instant SQLite `FTS5` search across JSON bodies, order IDs, and provider event IDs.
- **Masked Secrets & Redaction:** Signing secrets are write-only and encrypted at rest; `Authorization`, `Cookie`, `X-Api-Key`, `X-Telegram-Bot-Api-Secret-Token`, and custom `redact_json_paths` are scrubbed automatically.
- **Guarded Replay:** Replay failed events to `http://127.0.0.1:PORT` for safe reproduction, or replay to production behind an explicit confirmation interlock.

### Endpoints Overview & Circuit Breaker Status
![HookSplit Endpoints Overview](./docs/screenshots/ui-overview.png)

### Live Events & SQLite FTS5 Search
![HookSplit Events & FTS5 Search](./docs/screenshots/ui-events.png)

### Event Detail Inspector, Delivery Timeline & Guarded Replay
![HookSplit Event Detail & Replay](./docs/screenshots/ui-event-detail.png)

---

## AI-Assisted Debugging via MCP (`hooksplit mcp`)

Give Claude Desktop, Claude Code, Cursor, or OpenAI Codex safe, read-only visibility into failed webhooks and closed-loop `localhost` replay verification.

**Claude Desktop / Cursor (`mcpServers`):**

```json
{
  "mcpServers": {
    "hooksplit": {
      "command": "hooksplit",
      "args": ["mcp", "--db", "./hooksplit.db"]
    }
  }
}
```

**Codex CLI (`~/.codex/config.toml`):**

```toml
[mcp_servers.hooksplit]
command = "hooksplit"
args = ["mcp", "--db", "./hooksplit.db"]
```

Or connect any MCP client to a remote production gateway using a scoped `mcp_local` token:

```json
{
  "mcpServers": {
    "hooksplit": {
      "command": "hooksplit",
      "args": ["mcp", "--server", "https://hooks.yourdomain.com"],
      "env": {
        "HOOKSPLIT_TOKEN": "hst_..."
      }
    }
  }
}
```

**Exposed MCP Tools:**
1. `list_endpoints` — Active endpoints, circuit states, and DLQ counts (secrets masked).
2. `list_failed_events` — Recent `dead_letter` and `failed_sync` failures with HTTP codes.
3. `inspect_event` — Redacted headers, payload preview, and attempt excerpts isolated inside breakout-safe `<untrusted_webhook_payload>` delimiters.
4. `replay_event_to_localhost` — Hard-locked to `127.0.0.1` / `localhost` / `::1` (structurally blocks prompt-injection exfiltration to external hosts).
5. `trigger_test_fixture` — Sends freshly signed test webhooks strictly to `localhost`.

### Glama MCP Directory

[![hossainbuilds/hooksplit MCP server](https://glama.ai/mcp/servers/hossainbuilds/hooksplit/badges/score.svg)](https://glama.ai/mcp/servers/hossainbuilds/hooksplit)

Browse HookSplit's MCP tools and quality score on the [Glama listing](https://glama.ai/mcp/servers/hossainbuilds/hooksplit) or test interactively with [MCP Inspector](https://glama.ai/mcp/inspector).

---

## Production Docker Deployment

Binding to a non-loopback interface (`0.0.0.0`) **fails closed** unless `HOOKSPLIT_SECRET_KEY` and admin credentials (`HOOKSPLIT_ADMIN_PASSWORD_HASH` or `HOOKSPLIT_ADMIN_TOKEN`) are configured.

```bash
# 1. Generate Fernet master key, Argon2id password hash, and bootstrap admin token
hooksplit init-admin > .env

# 2. Launch hardened non-root container (read-only rootfs, persistent /data volume)
docker compose up -d
```

Place Caddy, Nginx, Traefik, or Cloudflare Tunnel in front of port `8787` for TLS termination. See [`docs/deployment.md`](./docs/deployment.md) for copy-paste reverse proxy configs.

---

## Reproducible Benchmark Results

Measured via [`python benchmarks/run_bench.py`](./benchmarks/run_bench.py) ingesting `1,973`-byte GitHub webhooks with active HMAC-SHA256 verification, header redaction, SQLite WAL persistence, and `FTS5` full-text indexing under `16` concurrent clients during a simulated downstream `503` outage followed by full queue drain:

- **Hardware & Runtime:** `AMD64 Family 23 Model 113 Stepping 0` (`16` logical cores), `Windows 11 (10.0.26300)`, local NVMe SSD, `Python 3.12.10`, `SQLite 3.49.1`.

| `HOOKSPLIT_SQLITE_SYNCHRONOUS` | Durability Guarantee | Sustained RPS | `p50` Latency | `p95` Latency | `p99` Latency | Process RSS | Dropped Events |
|---|---|---:|---:|---:|---:|---:|---:|
| **`FULL`** *(Default)* | Power-loss `fsync` before `200 OK` | `371.4 req/s` | `39.05 ms` | `54.98 ms` | `56.89 ms` | `53.01 MiB` | **`0`** (`150/150` recovered) |
| **`NORMAL`** | OS-crash WAL durable | `528.3 req/s` | `27.81 ms` | `41.86 ms` | `43.12 ms` | `55.49 MiB` | **`0`** (`300/300` recovered) |

Run `python benchmarks/run_bench.py` to reproduce on your target host.

---

## Documentation

- **Provider Setup Guides:** [`docs/providers.md`](./docs/providers.md)
- **Production Deployment & Reverse Proxies:** [`docs/deployment.md`](./docs/deployment.md)
- **Backups, Retention, Metrics & Operations:** [`docs/operations.md`](./docs/operations.md)
- **Architecture & Lifecycles:** [`ARCHITECTURE.md`](./ARCHITECTURE.md) & [`DATABASE_DESIGN.md`](./DATABASE_DESIGN.md)
- **REST, WebSocket, CLI & MCP Contracts:** [`API_SPECIFICATION.md`](./API_SPECIFICATION.md)
- **Security Threat Model (`T-01`..`T-21`) & Invariants:** [`SECURITY_THREAT_MODEL.md`](./SECURITY_THREAT_MODEL.md), [`DESIGN_INVARIANTS.md`](./DESIGN_INVARIANTS.md), & [`SECURITY.md`](./SECURITY.md)
- **Contributing Guide:** [`CONTRIBUTING.md`](./CONTRIBUTING.md)

---

## License

MIT License — see [`LICENSE`](./LICENSE).
