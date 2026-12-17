# HookSplit — Complete Implementation Roadmap (`ROADMAP.md`)

> **Status:** All 8 Phases + Post-Phase-8 Security & Code Review Remediation Complete (`PASS` — Verified `2026-12-17`, 123/123 tests, 88% cov) — **8 of 8 Implementation Phases Executed (`v0.1.0` Release Ready)**  
> **Phase Control Rule:** Strictly ONE approved phase at a time. Wait for explicit `APPROVE NEXT PHASE` from the project owner after every Phase Completion Report.

---

## 1. Master Phase Overview Table

| Phase | Name | Objectives | Main Deliverables | Tests | Completion Criteria | Dependencies |
|---:|---|---|---|---|---|---|
| **1** | **Foundation, Crypto & SQLite WAL Storage** *(DONE — Verified `2026-12-17`, 48/48 tests, 91% cov)* | Bootstrap isolated repo/venv, fail-closed config, Fernet/Argon2 crypto, versioned SQLite WAL single-writer + read pool, and CLI skeleton. | `pyproject.toml`, `LICENSE`, `config.py`, `crypto/`, `storage/`, `0001_initial.sql`, `cli/` (`db migrate`, `db backup`, `db prune`, `init-admin`). | Unit tests for config fail-closed (`INV-10`), crypto roundtrips, SQLite `STRICT` schema, concurrent reads + single writer, FTS5 escaping, online backup. | `ruff`, `mypy --strict`, `pytest` 100% green; `hooksplit db migrate` & `backup` verified on real SQLite `3.49.1` DB. | Stage One Approval |
| **2** | **Raw-Byte Ingestion & Core Async Providers** *(DONE — Verified `2026-12-17`, 58/58 tests, 91% cov)* | Implement streaming ASGI `/in/{slug}` capture, endpoint management API/CLI, and Tier-1A providers (`generic`, `stripe`, `github`, `telegram`). | `providers/base.py`, `generic.py`, `stripe.py`, `github.py`, `telegram.py`, `engine/ingest.py`, `engine/rate_limit.py`, `api/endpoints.py`, `api/tokens.py`, `app.py`. | Byte-level RFC/vendor crypto vectors, 1-byte mutation negative tests, duplicate-header smuggling tests, `413` chunked body limit, `503` on simulated DB failure (`INV-03`), token RBAC tests. | Exact raw bytes persisted prior to `200 OK`; zero secret leakage in API/DB (`INV-09`); all security & unit tests green. | Phase 1 |
| **3** | **SSRF-Safe Delivery Worker, Retries, Circuit Breaker & DLQ** *(DONE — Verified `2026-12-17`, 94/94 tests, 89% cov)* | Build socket-level SSRF-guarded HTTP delivery engine, exponential backoff + `Retry-After` scheduler, lease recovery, circuit breaker, DLQ, and guarded replay. | `network/ssrf.py`, `network/safe_transport.py`, `engine/worker.py`, `engine/backoff.py`, `engine/circuit.py`, `engine/retention.py`, `api/events.py`, `cli/main.py`. | `T-01..T-04` SSRF/DNS-rebinding/IPv6/redirect tests, `T-18` `64 KiB` response-bomb test, retry/DLQ state transitions, stale lease crash recovery, `confirm_production` replay interlock (`INV-06`). | Zero private IP or redirect leaks; crashed worker leases recover automatically; DLQ & replay verified end-to-end. | Phase 2 |
| **4** | **Challenge & Synchronous Providers (`WhatsApp`, `Discord`, `Shopify`, `Slack`)** *(DONE — Verified `2026-12-17`, 101/101 tests, 89% cov)* | Add protocol handshakes, Base64 HMAC, Ed25519 verification, `<2.5s` `sync_passthrough`, and `discord_auto_defer`. | `providers/whatsapp.py`, `discord.py`, `shopify.py`, `slack.py`, sync passthrough & auto-defer paths in `engine/ingest.py` & `engine/worker.py`. | Meta `GET hub.challenge` XSS/token tests, Slack signed `url_verification`, Discord Ed25519 `PING` + negative probe `401` + `<2.5s` sync response + `type: 5` auto-defer, Shopify Base64 HMAC vectors. | All 8 intended providers verified against official vendor specs with full negative test suites. | Phase 3 |
| **5** | **Local Dev WebSocket Tap (`hooksplit tap`) & Fixture Simulator (`hooksplit trigger`)** *(DONE — Verified `2026-12-17`, 107/107 tests, 89% cov)* | Enable live read-only mirroring to `localhost` over authenticated outbound WebSocket plus offline signed webhook simulation. | `tap/hub.py`, `tap/filters.py`, `tap/client.py`, `providers/fixtures.py`, `cli/main.py`. | `T-20` CSWSH rejection & bounded queue backpressure test, header/JSON-path filter tests, read-only isolation test (`localhost` `500` never alters prod event status, `INV-05`), signed fixture roundtrip tests. | Live event splits cleanly to both prod server and local listener via `WSS` with zero prod interference. | Phase 4 |
| **6** | **Web Inspector Dashboard (`Jinja2` + Local `HTMX`)** *(DONE — Verified `2026-12-17`, 111/111 tests, 88% cov)* | Ship secure server-rendered dashboard for endpoint overview, FTS5 event search, payload/attempt inspection, and guarded replay. | `ui/auth.py`, `ui/csrf.py`, `ui/routes.py`, `ui/templates/*.html`, `ui/static/htmx.min.js`, `ui/static/app.css`. | `T-10..T-12` XSS payload injection tests, CSP header enforcement, login rate-limit & Argon2 session tests, CSRF rejection tests, replay confirmation UI tests. | Full browser/ASGI UI workflow verified with strict `CSP: default-src 'self'` and zero unescaped output. | Phase 5 |
| **7** | **MCP Server Integration (`hooksplit mcp`)** *(DONE — Verified `2026-12-17`, 115/115 tests, 88% cov)* | Provide AI coding assistants (`Claude Code`, `Cursor`, `Gemini`) safe redacted failure inspection, fixture triggering, and localhost-locked replay. | `mcp_server/server.py`, `mcp_server/redaction.py`, `cli/main.py`. | MCP JSON-RPC `stdio` tool execution tests, `T-16` header/JSON-path redaction verification, `T-21` non-loopback replay rejection (`INV-06`). | All 5 MCP tools verified via `mcp` client session; zero secrets or non-localhost replays permitted. | Phase 5 *(or 6)* |
| **8** | **Observability, Docker, CI/CD, Benchmarks & `v0.1.0` Release Readiness** *(DONE — Verified `2026-12-17`, 123/123 tests incl. `R-01..R-05` review fixes, 88% cov; wheel + clean venv verified; Docker daemon offline reported transparently)* | Add `/healthz`, `/readyz`, `/metrics`, structured JSON log sanitizer, Dockerfile/Compose, GitHub Actions workflows, reproducible benchmark, and full docs. | `api/observability.py`, `logging_config.py`, `Dockerfile`, `docker-compose.yml`, `.github/workflows/*.yml`, `benchmarks/run_bench.py`, `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/*.md`. | Metrics & readiness endpoint tests, log secret-scrubbing tests, `R-01..R-05` regression tests, clean wheel install smoke test (`pip install dist/*.whl`), reproducible benchmark run, Docker build test (if daemon active; else reported honestly). | Full regression suite + static checks green, wheel builds & runs cleanly, complete operator/contributor docs audited. | Phases 1–7 |

---

## 2. Detailed Phase Specifications

### Phase 1 — Foundation, Crypto & SQLite WAL Storage
- **Implementation Scope:** Initialize Git repo and `.venv` inside `d:\Uncensored-dev\hooksplit`; create `pyproject.toml` (`hatchling`), `LICENSE` (MIT), `src/hooksplit/config.py`, `src/hooksplit/crypto/` (Fernet box, Argon2id password hasher, SHA-256 token hasher, `constant_time_equal`), `src/hooksplit/storage/` (`0001_initial.sql`, migration runner with pre-migration `.bak` backup, `SingleThreadSQLiteWriter`, read-only pool, FTS5 phrase escaper, repositories for `endpoints`, `events`, `delivery_attempts`, `api_tokens`, `audit_logs`), and minimal CLI (`hooksplit --version`, `hooksplit init-admin`, `hooksplit db migrate`, `hooksplit db backup`).
- **Must NOT Implement Yet:** HTTP server routes, webhook providers, network delivery, Web UI, or MCP.
- **Technical Risks:** Windows file-handle locking on temporary SQLite `.db-wal` files during `pytest` teardown (mitigate with explicit `engine.close()` context managers).
- **Acceptance Criteria & Definition of Done:**
  - `hooksplit db migrate` creates a valid WAL + `STRICT` schema database.
  - `hooksplit db backup` produces an integrity-checked (`PRAGMA integrity_check`) snapshot during concurrent simulated writes.
  - Non-loopback host config without `HOOKSPLIT_SECRET_KEY` + admin credentials fails closed.
  - `ruff check`, `ruff format --check`, `mypy --strict`, and `pytest` pass with 0 errors.

### Phase 2 — Raw-Byte Ingestion & Core Async Providers
- **Implementation Scope:** `Starlette` app factory, chunk-streaming `/in/{slug}` body/header limiter, inbound per-endpoint token-bucket rate limiter, `ProviderAdapter` protocol + `generic`, `stripe`, `github`, and `telegram` adapters, `api_tokens` Bearer middleware, `/api/v1/endpoints` CRUD + `/api/v1/tokens` CRUD + corresponding `hooksplit endpoint` / `hooksplit token` CLI commands.
- **Must NOT Implement Yet:** Outbound HTTP forwarding worker (ingested valid events stop cleanly in `status='queued'`).
- **Technical Risks:** Accidental body decoding before HMAC check; multi-value header loss.
- **Acceptance Criteria & Definition of Done:**
  - Valid `stripe`, `github`, `telegram`, and `generic` requests persist byte-identical `raw_body` BLOBs and return `200 OK`.
  - Invalid signatures, expired Stripe timestamps (`>300s`), oversized bodies (`>MAX_BODY_BYTES`), and unauthorized `/api/v1/*` requests fail with `401`, `413`, and `401/403` respectively.
  - Forced SQLite write failure returns `503 Service Unavailable` (`INV-03`).

### Phase 3 — SSRF-Safe Delivery Worker, Retries, Circuit Breaker & DLQ
- **Implementation Scope:** `SafeNetworkBackend` (`httpcore.AsyncNetworkBackend`) blocking private IPv4/IPv6/mapped-IPv6/cloud-metadata and DNS rebinding (`follow_redirects=False`, `64 KiB` response stream cap); async delivery worker with lease claiming (`locked_until_ms`), per-endpoint concurrency semaphores, exponential backoff + full jitter + `Retry-After`, circuit breaker (`closed`/`open`/`half_open`), DLQ promotion, retention pruner, `/api/v1/events` list/search/inspect/raw/replay endpoints, and `hooksplit events` + `hooksplit replay` CLI.
- **Technical Risks:** Race conditions between manual replay and background worker (mitigate via atomic status check inside single-writer claim transaction).
- **Acceptance Criteria & Definition of Done:**
  - All `T-01..T-04` and `T-18` SSRF/DoS security tests pass.
  - Transient `500`/`429` failures retry and succeed; terminal failures transition to `dead_letter`; stale `delivering` leases recover after simulated crash.
  - Production replay fails without `confirm_production` and succeeds when explicitly confirmed.

### Phase 4 — Challenge & Synchronous Providers (`WhatsApp`, `Discord`, `Shopify`, `Slack`)
- **Implementation Scope:** `whatsapp` (`GET hub.challenge` + `POST X-Hub-Signature-256`), `shopify` (Base64 `X-Shopify-Hmac-Sha256`), `slack` (`v0=` timestamped HMAC + signed `url_verification`), and `discord` (`Ed25519` + signed `PING` + `<2.5s` `sync_passthrough` + `discord_auto_defer`).
- **Technical Risks:** Discord's strict `3.0s` timeout and negative-signature security probes.
- **Acceptance Criteria & Definition of Done:**
  - Unsigned/badly signed Discord `PING` and Slack `url_verification` requests return `401`.
  - Valid `sync_passthrough` forwards and returns downstream JSON within `<2.5s`; `discord_auto_defer` returns `{"type": 5}` immediately and enqueues async delivery.

### Phase 5 — Local Dev WebSocket Tap & Provider Fixture Simulator
- **Implementation Scope:** `WSS /api/v1/tap/stream` hub with Bearer `tap` token auth, bounded per-client queue (`256`), header + JSON-path filtering, `hooksplit tap` local forwarder CLI (`X-HookSplit-Tap: true`), and `hooksplit trigger` signed fixture generator for all 8 providers (`--malformed-sig`, `--expired-ts`, `--duplicate` flags).
- **Technical Risks:** Slow WebSocket client backpressure or accidental cookie auth enabling CSWSH.
- **Acceptance Criteria & Definition of Done:**
  - `hooksplit tap` mirrors live matching events to a local test HTTP server while production delivery succeeds independently—even when the local server returns `500` or hangs (`INV-05`).
  - `hooksplit trigger` fixtures pass live verification on every corresponding provider adapter.

### Phase 6 — Web Inspector Dashboard (`Jinja2` + Local `HTMX`)
- **Implementation Scope:** `/ui/*` routes, Argon2id login + rate limiter, signed `HttpOnly; SameSite=Strict` sessions, CSRF middleware, strict `CSP` headers, endpoints status view, FTS5 live event search & filter view, event detail view (headers, payload viewer, delivery attempts timeline), and guarded Replay modal.
- **Technical Risks:** Stored XSS via untrusted webhook headers/bodies or CSRF on replay/delete actions.
- **Acceptance Criteria & Definition of Done:**
  - All `T-10..T-12` XSS/CSP/CSRF security tests pass; zero external CDN requests; secrets remain masked everywhere.

### Phase 7 — MCP Server Integration (`hooksplit mcp`)
- **Implementation Scope:** `stdio` MCP server (`mcp>=2,<3`) implementing `list_endpoints`, `list_failed_events`, `inspect_event`, `replay_event_to_localhost`, and `trigger_test_fixture`, complete with header/JSON-path redaction and `<untrusted_webhook_payload>` framing.
- **Technical Risks:** Accidental replay to non-loopback host or leaking auth headers into LLM context.
- **Acceptance Criteria & Definition of Done:**
  - In-process MCP client session verifies all 5 tools; non-loopback URLs passed to `replay_event_to_localhost` and `trigger_test_fixture` are rejected unconditionally (`INV-06`).

### Phase 8 — Observability, Docker, CI/CD, Benchmarks & Release Readiness
- **Implementation Scope:** `/healthz`, `/readyz`, `/metrics` (Prometheus), JSON log secret scrubber, multi-stage non-root `Dockerfile`, `docker-compose.yml`, `.github/workflows/{ci,docker,publish}.yml` (OIDC Trusted Publishing), `benchmarks/run_bench.py`, `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, and `docs/` guides.
- **Technical Risks:** Docker Desktop engine daemon currently offline on host Windows machine (`npipe:////./pipe/dockerDesktopLinuxEngine` stopped during Stage One audit). If still offline during Phase 8, `Dockerfile` will be linted and wheel build/install verified locally while live `docker build`/`docker run` is transparently reported as `NOT VERIFIED (Docker daemon stopped)` unless started.
- **Acceptance Criteria & Definition of Done:**
  - Full test suite, `ruff`, `mypy --strict`, wheel build (`python -m build`), clean venv wheel install smoke test, and reproducible local SQLite benchmark completed and recorded truthfully.
