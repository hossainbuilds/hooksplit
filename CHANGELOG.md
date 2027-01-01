# Changelog

All notable changes to HookSplit are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2027-01-01

### Added
- **CLI Event Time Filters (#5 by @zakehowell):** Added `--since` and `--until` flags to `hooksplit events list` supporting UTC ISO-8601 timestamps and relative ages (e.g. `1h`, `7d`).
- **GitLab Webhook Provider (#11 by @yashg18-bit):** Added first-party `gitlab` webhook verifier validating `X-Gitlab-Token` in constant time with secret redaction and signed fixture support.
- **CLI Provider Discovery (#12 by @GudavalliAchyuth):** Added `hooksplit providers list` (table and `--json` output) showing registered webhook providers, signature headers, and signed fixture support.
- **MCP Directory & Release Metadata:** Added `glama.json` manifest, `server.json` MCP Registry metadata, and automated release workflow.

### Fixed
- **Web Inspector Browser POSTs:** Updated `Referrer-Policy` to `same-origin` so Chromium-based browsers include `Referer` headers on authenticated dashboard `POST` requests.

## [0.1.0] - 2026-12-17

### Added
- **Core SQLite WAL Storage & Cryptography:**
  - Embedded SQLite 3 `WAL` storage engine with serialized single-writer thread, `PRAGMA query_only=ON` read pool, `STRICT` schema migrations with automatic pre-migration `.bak` rollback safety, `FTS5` full-text payload indexing, online backup (`hooksplit db backup`), and bounded-batch TTL retention pruning across standard events, DLQ events, and administrative `audit_logs` (`hooksplit db prune`).
  - Fernet (`AES-128-CBC + HMAC-SHA256`) at-rest endpoint secret encryption, Argon2id admin password hashing (`hooksplit init-admin`), `hst_...` SHA-256 hashed RBAC API tokens (`admin`, `operator`, `tap`, `metrics`, `mcp_local`) with slug-or-ID endpoint scope resolution, and fail-closed non-loopback startup validation.
- **Raw-Byte Webhook Ingestion & 8 Verified Provider Adapters:**
  - Streaming chunk-bounded ASGI ingestion (`/in/{slug}`) preserving unmodified raw bytes prior to verification and durable commit (`503` on storage failure so upstream providers retain events).
  - First-party verification & protocol handshake adapters for `stripe`, `github`, `whatsapp` (`GET hub.challenge` + `POST HMAC`), `discord` (`Ed25519` + signed `PING` + `<2.5s` `sync_passthrough` + `discord_auto_defer`), `telegram` (with `[REDACTED]` storage and verified-only production outbound `X-Telegram-Bot-Api-Secret-Token` restoration), `shopify` (Base64 HMAC), `slack` (`v0=` timestamped HMAC + signed `url_verification`), and `generic`.
- **SSRF-Guarded Delivery Engine, Retries, Circuit Breaker & DLQ:**
  - Custom `httpcore.AsyncNetworkBackend` (`SafeNetworkBackend`) blocking private IPv4/IPv6, loopback, link-local, CGNAT, cloud metadata (`169.254.169.254`), DNS rebinding, HTTP redirects, and `>64 KiB` response bombs.
  - Background delivery worker with lease crash recovery (`locked_until_ms` + orphaned `delivering_sync` recovery), full-jitter exponential backoff, `Retry-After` support, per-endpoint concurrency limits, `closed`/`open`/`half_open` circuit breaker, Dead-Letter Queue (DLQ), and confirmation-gated single/batch replay.
- **Live Local Dev Tap & Signed Fixture Simulator:**
  - Outbound WebSocket live tap (`WSS /api/v1/tap/stream` + `hooksplit tap`) with CSWSH-resistant Bearer-only auth, bounded `256`-item ring buffer backpressure, header + JSON dot-path filtering, `X-HookSplit-Tap: true` tagging, and strict read-only production isolation.
  - Offline signed webhook simulator (`hooksplit trigger`) covering 22 fixture variants across all 8 providers with `--override`, `--malformed-sig`, `--expired-ts`, `--duplicate`, and `--print-public-key`.
- **Web Inspector Dashboard & MCP Server:**
  - Server-rendered `Jinja2` + bundled local `htmx 2.0.4` + self-hosted `app.css` dashboard (`/ui`) with strict `Content-Security-Policy: default-src 'self'`, per-IP login rate limiting, `HttpOnly; SameSite=Strict` Fernet cookies, instant token-revocation session invalidation, synchronizer CSRF tokens, FTS5 search, masked secrets, and guarded replay.
  - `stdio` Model Context Protocol server (`hooksplit mcp` via `mcp>=2.0,<3.0`) exposing `list_endpoints`, `list_failed_events`, `inspect_event`, `replay_event_to_localhost`, and `trigger_test_fixture` with secret pattern scrubbing, breakout-safe `<untrusted_webhook_payload>` framing, and unconditional loopback URL locking.
- **Observability, Packaging & Operations:**
  - `/healthz`, `/readyz`, authenticated Prometheus `/metrics`, secret-scrubbing JSON/console loggers, multi-stage non-root `Dockerfile`, hardened `docker-compose.yml`, GitHub Actions CI/CD + PyPI OIDC workflows, and reproducible benchmark suite (`benchmarks/run_bench.py`).
