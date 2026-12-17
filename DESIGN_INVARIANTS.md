# HookSplit — Design Invariants (`DESIGN_INVARIANTS.md`)

> **Status:** Active Architectural Contract (Stage One — Pre-Implementation)  
> **Repository Target:** `hossainbuilds/hooksplit`  
> **Rule:** Every pull request, phase implementation, and code review MUST verify compliance with all invariants below. Any proposed deviation requires an explicit amendment in `DECISIONS.md` approved by the project owner.

---

## INV-01: Raw-Byte Integrity Before Parsing
Inbound HTTP request bodies MUST be read once as raw immutable `bytes` directly from the ASGI `receive` stream (enforcing `MAX_BODY_BYTES` chunk-by-chunk before full buffering). JSON decoding, form parsing, character re-encoding, or whitespace normalization MUST NEVER execute prior to cryptographic signature verification and raw-byte persistence.

## INV-02: Constant-Time Secret and Digest Comparison
Every secret, API key, session token, webhook `verify_token`, and HMAC digest comparison MUST execute via `hmac.compare_digest` on equal-encoding byte sequences (or PyCA `cryptography` `Ed25519PublicKey.verify` for Ed25519). Standard `==` or `!=` operators on secrets or digests are strictly forbidden.

## INV-03: Persist-Before-Acknowledge Durability
For every accepted inbound webhook event (`async_queue` and `discord_auto_defer` modes, plus audit capture in `sync_passthrough` mode), the raw headers, raw body bytes, verification outcome, and initial delivery state MUST be committed to SQLite before the gateway transmits a `2xx` HTTP response to the upstream webhook provider. If storage fails, the gateway MUST return `503 Service Unavailable` so the upstream provider retains and retries the event.

## INV-04: Socket-Level SSRF & DNS-Rebinding Defense
Outbound webhook deliveries from the gateway server MUST NEVER pass unvalidated hostnames to default OS HTTP transports. Every outbound connection MUST resolve DNS once inside a custom `httpcore.AsyncNetworkBackend`, reject private, loopback, link-local, cloud-metadata (`169.254.169.254`), multicast, unspecified, and IPv4-mapped IPv6 private addresses (unless explicitly allowlisted via `HOOKSPLIT_ALLOW_PRIVATE_TARGETS`), connect directly to the validated IP literal while preserving TLS SNI and HTTP `Host`, and enforce `follow_redirects=False`.

## INV-05: Strict Isolation Between Production Delivery and Local Dev Tap
Local development mirroring (`hooksplit tap`) MUST be strictly read-only with respect to production state:
1. Tap forwarding runs asynchronously outside the critical path of upstream acknowledgement and primary production delivery.
2. HTTP responses, errors, or timeouts from a developer's `localhost` tap target MUST NEVER alter production event status, trigger production retries, or return data to the upstream provider.
3. Tap requests delivered to `localhost` MUST carry `X-HookSplit-Tap: true` so local handlers can suppress non-idempotent external side effects if configured.

## INV-06: Explicit Guardrails Against Accidental Production Replay
Event replay operations MUST default to explicit destination targeting:
1. CLI and API replays targeting a production destination URL MUST require an explicit opt-in flag (`--confirm-production` / `"confirm_production": true`).
2. The MCP server (`hooksplit mcp`) MUST disallow replaying events to production destinations by default (`HOOKSPLIT_MCP_ALLOW_PROD_REPLAY=false`), permitting AI coding agents to replay events only against local sandbox/tap targets (`localhost` / `127.0.0.1`).

## INV-07: Protocol-Accurate Synchronous vs. Asynchronous Handling
The gateway MUST NOT treat synchronous interaction protocols as silent asynchronous queues:
1. Provider `GET`/`POST` setup challenges (Meta `hub.challenge`, Slack signed `url_verification`, Discord signed `type: 1` `PING`) MUST be cryptographically verified first and answered inline according to the provider's exact content-type and status specification.
2. Discord Interactions (`type >= 2`) MUST operate in `sync_passthrough` mode (bounded `<2.5s` upstream timeout within Discord's `3.0s` deadline) or explicit `discord_auto_defer` mode (`{"type": 5}`), never returning an empty `200 OK` body that breaks Discord's client UX.

## INV-08: Single-Writer Non-Blocking SQLite Concurrency
SQLite connections MUST enforce `PRAGMA journal_mode=WAL`, `PRAGMA foreign_keys=ON`, and `PRAGMA busy_timeout=5000`. All write transactions MUST execute sequentially on a dedicated single-thread executor (`max_workers=1`) off the `asyncio` event loop so disk `fsync` operations never stall concurrent network I/O or trigger `SQLITE_BUSY` deadlocks between competing in-process writers.

## INV-09: Zero Secret Leakage in Logs, UI, Exports, or MCP Responses
Signing secrets, bearer tokens, session cookies, and configured sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Telegram-Bot-Api-Secret-Token`) MUST NEVER be written to structured logs, rendered unmasked in the Web Dashboard, or exposed through MCP tool outputs. Secrets stored at rest for endpoint verification MUST be encrypted using an instance master key (`Fernet` / AES-128-CBC + HMAC-SHA256 via `cryptography`) or kept write-only in API responses.

## INV-10: Fail-Closed Authentication on Non-Loopback Interfaces
The server MUST refuse to start on any non-loopback network interface (`0.0.0.0`, `::`, or public IP) unless administrative authentication credentials (`HOOKSPLIT_ADMIN_PASSWORD_HASH` or `HOOKSPLIT_ADMIN_TOKEN` plus `HOOKSPLIT_SECRET_KEY`) are explicitly configured.

## INV-11: Untrusted Payload Rendering Safety
Every webhook payload, header name, header value, query string, and downstream error response is untrusted attacker-controlled input. The Web Dashboard MUST enforce strict HTML auto-escaping, render raw responses inside `<pre><code>` text nodes (never `innerHTML` or `|safe`), set `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'`, and return `text/plain; charset=utf-8` with `X-Content-Type-Options: nosniff` on raw payload endpoints.

## INV-12: Bounded Resource Consumption
Every queue, buffer, and table MUST have an explicit upper bound:
- Inbound request body size (`HOOKSPLIT_MAX_BODY_BYTES`, default `5,242,880` bytes / 5 MiB; returns `413 Content Too Large`).
- Header count and total header bytes.
- Downstream response body capture size stored per delivery attempt (default `65,536` bytes / 64 KiB truncation).
- Active WebSocket tap buffer queue per client (bounded ring buffer; slow tap clients drop tap frames with a counter warning rather than exhausting server RAM).
- Automatic event retention pruning (`HOOKSPLIT_RETENTION_DAYS`, default `14` days).
