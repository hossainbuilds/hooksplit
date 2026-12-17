# HookSplit — Master Project Plan (`PROJECT_PLAN.md`)

> **Project:** HookSplit (`hooksplit`)  
> **Target Repository:** `https://github.com/hossainbuilds/hooksplit`  
> **License:** MIT  
> **Current Stage:** All 8 Phases + Post-Phase-8 Review Remediation Complete (`PASS` — 123/123 tests, 88% coverage, `v0.1.0` Release Ready)  
> **Last Updated:** 2026-12-17

---

## 1. Executive Summary

**HookSplit** is a self-hosted, single-container inbound webhook gateway written in Python (`3.11+`) backed by embedded SQLite (`WAL` mode + `FTS5`). It sits between external webhook providers (Stripe, GitHub, WhatsApp Cloud API, Discord, Telegram, Shopify, Slack, and generic HTTP senders) and a developer's production backend, solving three persistent operational failures:

1. **Single Callback URL Lock-In:** Providers such as Meta WhatsApp Cloud API, Telegram Bot API, and Discord Interactions bind to a single webhook URL. HookSplit keeps production running 24/7 while allowing developers to mirror filtered live events to `http://localhost:PORT` via an authenticated outbound WebSocket CLI (`hooksplit tap`) with zero provider reconfiguration and zero risk of corrupting production delivery state.
2. **Silent Event Loss During Deploys & Outages:** HookSplit verifies cryptographic signatures on raw unparsed request bytes, commits the event durably to SQLite (`PRAGMA synchronous=FULL` default) before returning `2xx` to the provider, and delivers asynchronously with exponential backoff, jitter, `Retry-After` handling, circuit breaking, and dead-letter promotion with guarded 1-click replay.
3. **Inconsistent Cryptography & Protocol Quirks:** HookSplit centralizes constant-time HMAC-SHA256 (Hex and Base64), timestamp replay windows, Ed25519 verification, setup challenges (`hub.challenge`, Slack `url_verification`, Discord signed `PING`), synchronous 3-second Discord interaction forwarding, socket-level SSRF protection, offline fixture simulation (`hooksplit trigger`), and local AI debugging via Model Context Protocol (`hooksplit mcp`).

---

## 2. Repository & Environment Audit Baseline (Verified `2026-12-17`)

### 2.1 Filesystem & Git State
- **Parent Workspace (`d:\Uncensored-dev`):** Multi-project local directory; **not** a Git repository. Contains unrelated projects that MUST remain untouched.
- **Project Root (`d:\Uncensored-dev\hooksplit`):** Newly established clean directory dedicated exclusively to `HookSplit`. Contains zero application code prior to Phase 1 approval—only the 9 Stage One planning specifications.

### 2.2 Local Runtime & Toolchain Inventory
| Tool / Component | Verified Local Status (`2026-12-17`) | Planning Action |
|---|---|---|
| **Operating System** | Windows (`PowerShell 5.1`) | Cross-platform paths (`pathlib.Path`), POSIX container builds in CI/Docker |
| **Python** | `Python 3.12.10` (`pip 26.2.1`) | Create isolated project `.venv` inside `d:\Uncensored-dev\hooksplit\.venv` in Phase 1 |
| **Embedded SQLite** | `SQLite 3.49.1` (`ENABLE_FTS5=True`, `JSON1=True`) | Native stdlib `sqlite3` ready for WAL + FTS5 payload indexing |
| **OpenSSL** | `OpenSSL 3.0.16` | Full TLS 1.2/1.3 & SHA-256 support |
| **Git** | `git 2.56.1.windows.1` | Initialize `git init -b main` inside `d:\Uncensored-dev\hooksplit` in Phase 1 |
| **Pytest** | `pytest 9.1.1` global (install pinned dev deps in `.venv`) | Install `pytest`, `pytest-asyncio`, `pytest-cov`, `ruff`, `mypy` in `.venv` |
| **`uv` / `ruff` / `mypy`** | Not on global `PATH` | Install `ruff` and `mypy` directly inside `.venv` via `pip` during Phase 1 |
| **Docker CLI & Engine** | `Docker CLI 29.8.0` installed; Linux daemon pipe currently stopped | Validate Dockerfile syntax statically; require Docker Desktop engine running before claiming Phase 8 container runtime verification (otherwise report `NOT VERIFIED` per Operating Principle 2.C) |

---

## 3. Scope Boundaries

### 3.1 In-Scope for `v1.0.0`
- Raw-byte HTTP/HTTPS webhook ingestion with configurable body/header limits.
- Provider verification and protocol handshakes for `generic`, `stripe`, `github`, `telegram`, `whatsapp`, `discord`, `shopify`, and `slack`.
- Durable SQLite WAL storage, FTS5 full-text payload search, encrypted-at-rest endpoint secrets, online SQLite backup CLI, and TTL retention pruning.
- Background async delivery worker with exponential backoff + full jitter, `Retry-After` parsing, per-endpoint concurrency cap, circuit breaker, and dead-letter queue (DLQ).
- Synchronous passthrough (`<2.5s`) and `discord_auto_defer` modes for Discord Interactions.
- Socket-level SSRF & DNS-rebinding guarded outbound HTTP client (`httpcore.AsyncNetworkBackend`).
- Guarded replay engine (CLI, REST API, Web UI) with production-confirmation interlocks.
- Authenticated outbound WebSocket local development tap (`hooksplit tap`) with header/JSON-path filtering and read-only production isolation.
- Offline cryptographically signed provider fixture simulator (`hooksplit trigger`).
- Server-rendered Web Dashboard (`Jinja2` + local `HTMX` + static CSS) with Argon2 password auth, CSRF protection, masked secrets, and live inspection.
- Local/stdio MCP server (`hooksplit mcp`) with PII/header redaction and localhost-only default replay lock.
- Production diagnostics (`/healthz`, `/readyz`, `/metrics` Prometheus text exposition, structured JSON logs) and multi-arch Docker packaging + CI/CD workflows.

### 3.2 Explicitly Out-of-Scope (Non-Goals)
- Multi-tenant B2B **outbound** customer webhook portals (solved by `svix-webhooks` and `hookdeck/outpost`).
- Arbitrary user-supplied JavaScript/Python `eval()` payload transformation engines inside the gateway (avoids sandbox-escape RCE attack surface).
- Distributed multi-master clustering (single-node vertical deployment by design; see `ADR-004`).
- Built-in public TLS termination (handled cleanly by Caddy, Nginx, Traefik, or Cloudflare Tunnel in front of `HookSplit`).

---

## 4. Development & Quality Standards

### 4.1 Repository Layout (Target)
```text
hooksplit/
├── .github/
│   ├── ISSUE_TEMPLATE/
│   │   ├── bug_report.yml
│   │   └── new_provider.yml
│   ├── pull_request_template.md
│   └── workflows/
│       ├── ci.yml
│       ├── docker.yml
│       └── publish.yml
├── docs/                        # Operational, provider setup & deployment guides
├── src/
│   └── hooksplit/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli/                 # CLI commands: serve, endpoint, events, replay, tap, trigger, db, mcp
│       ├── config.py            # Environment & TOML config loader + startup fail-closed validator
│       ├── crypto/              # Fernet secret-at-rest box, constant-time helpers, password/token hashing
│       ├── storage/             # SQLite WAL engine, migrations, single-writer thread, repositories
│       ├── providers/           # ProviderAdapter protocol + 8 verified provider modules + fixtures
│       ├── network/             # SafeNetworkBackend (SSRF/DNS-rebinding guard) + delivery client
│       ├── engine/              # ASGI ingest routes, retry scheduler, circuit breaker, retention pruner
│       ├── tap/                 # WebSocket tap hub (server), filter matcher, local forwarder (client)
│       ├── api/                 # Authenticated JSON REST API (/api/v1/...) + Prometheus /metrics
│       ├── ui/                  # Jinja2 templates, CSRF/session auth, static assets (htmx + app.css)
│       └── mcp_server/          # MCP stdio tools with redaction & localhost replay guardrail
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── security/
│   └── fixtures/
├── ARCHITECTURE.md
├── API_SPECIFICATION.md
├── DATABASE_DESIGN.md
├── DECISIONS.md
├── DESIGN_INVARIANTS.md
├── PROJECT_PLAN.md
├── ROADMAP.md
├── SECURITY_THREAT_MODEL.md
├── TESTING_STRATEGY.md
├── CONTRIBUTING.md              # Added in Phase 8
├── SECURITY.md                  # Added in Phase 8
├── CHANGELOG.md                 # Added in Phase 8
├── Dockerfile                   # Added in Phase 8
├── docker-compose.yml           # Added in Phase 8
├── LICENSE                      # MIT, added in Phase 1
├── README.md                    # Added in Phase 1, finalized in Phase 8
└── pyproject.toml               # Added in Phase 1
```

### 4.2 Tooling, Dependencies & Versioning
- **Runtime Dependencies (Strictly Minimized):**
  - `starlette>=0.40,<2.0`
  - `uvicorn[standard]>=0.30,<1.0`
  - `httpx>=0.27,<1.0`
  - `cryptography>=43.0,<52.0`
  - `argon2-cffi>=23.1,<26.0`
  - `jinja2>=3.1,<4.0`
  - `mcp>=2.0,<3.0` (optional extra `hooksplit[mcp]` or core if lightweight; evaluated in Phase 7 so minimal server deployments stay lean)
- **Dev & QA Dependencies:** `pytest>=8.0`, `pytest-asyncio>=0.24`, `pytest-cov>=5.0`, `ruff>=0.8`, `mypy>=1.13`.
- **Code Quality Gates (Mandatory Every Phase):**
  - `ruff check src tests` (0 warnings/errors)
  - `ruff format --check src tests` (100% formatted)
  - `mypy --strict src` (0 type errors)
  - `pytest -q --cov=hooksplit` (all tests green; phase-specific security & negative tests passing)
- **Versioning:** Semantic Versioning `2.0.0` (`0.1.0` through pre-1.0 milestones or `1.0.0` upon completing all 8 phases and operational verification).

---

## 5. Canonical Planning Document Index

1. [`PROJECT_PLAN.md`](file:///d:/Uncensored-dev/hooksplit/PROJECT_PLAN.md) — Master scope, workspace audit, directory layout, and governance.
2. [`ARCHITECTURE.md`](file:///d:/Uncensored-dev/hooksplit/ARCHITECTURE.md) — Component boundaries, request/event/delivery/tap lifecycles, and Mermaid diagrams.
3. [`DATABASE_DESIGN.md`](file:///d:/Uncensored-dev/hooksplit/DATABASE_DESIGN.md) — Complete SQLite WAL schema, state machines, indexes, FTS5 triggers, concurrency, and backup/retention.
4. [`API_SPECIFICATION.md`](file:///d:/Uncensored-dev/hooksplit/API_SPECIFICATION.md) — HTTP ingestion routes, Admin REST API, WebSocket Tap protocol, CLI flags, env vars, Python protocols, and MCP tool contracts.
5. [`SECURITY_THREAT_MODEL.md`](file:///d:/Uncensored-dev/hooksplit/SECURITY_THREAT_MODEL.md) — 21-vector STRIDE/protocol threat analysis with concrete mitigations and automated verification methods.
6. [`TESTING_STRATEGY.md`](file:///d:/Uncensored-dev/hooksplit/TESTING_STRATEGY.md) — Unit, byte-level crypto, database crash/locking, SSRF adversarial, integration, and benchmark methodology.
7. [`ROADMAP.md`](file:///d:/Uncensored-dev/hooksplit/ROADMAP.md) — 8 sequential, human-gated implementation phases with exact files, tests, risks, and Definitions of Done.
8. [`DESIGN_INVARIANTS.md`](file:///d:/Uncensored-dev/hooksplit/DESIGN_INVARIANTS.md) — 12 non-negotiable architectural and security invariants.
9. [`DECISIONS.md`](file:///d:/Uncensored-dev/hooksplit/DECISIONS.md) — Architectural Decision Records (`ADR-001` through `ADR-009`).
