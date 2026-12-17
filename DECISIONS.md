# HookSplit — Architectural Decision Records (`DECISIONS.md`)

> **Status:** Stage One Approved Baseline (Pre-Implementation)  
> **Format:** Lightweight ADR (Context -> Options Considered -> Decision -> Trade-offs & Consequences)

---

## ADR-001: Standalone Project Directory Isolation (`d:\Uncensored-dev\hooksplit`)

- **Context:** Audit of `d:\Uncensored-dev` confirmed it is a local multi-project parent folder (not a Git repository) hosting multiple unrelated codebases and local operational files. `HookSplit` is destined for public open-source publication at `github.com/hossainbuilds/hooksplit`.
- **Options Considered:**
  1. Place files directly in `d:\Uncensored-dev\`.
  2. Encapsulate the entire repository inside `d:\Uncensored-dev\hooksplit\` with its own future `.git`, `.venv`, and documentation root.
- **Decision:** Option 2 (`d:\Uncensored-dev\hooksplit\`).
- **Consequences:** Complete filesystem isolation, zero risk of overwriting existing workspace files, and zero risk of staging unrelated workspace files into Git history.

---

## ADR-002: Runtime Language & Packaging (`Python 3.11+` + `hatchling`)

- **Context:** The local environment runs `Python 3.12.10` with SQLite `3.49.1` (`FTS5` and `JSON1` enabled) and OpenSSL `3.0.16`. The maintainer's verified open-source track record (`bangla-ai-eval`, `bangla-tools-mcp`) uses Python `3.10+`, `hatchling`, `pytest`, PyPI OIDC Trusted Publishing, and the official `mcp` Python SDK.
- **Options Considered:**
  1. **Go single binary:** Low memory footprint and trivial static distribution, but lacks native first-party alignment with the maintainer's existing Python/MCP workflow and slows community contribution from Python bot/AI developers.
  2. **Python `3.11+` (`hatchling` wheel + slim Docker image):** Native `asyncio`, `Starlette`, `httpx`, `cryptography`, stdlib `sqlite3`, and official `mcp` SDK (`mcp>=2,<3`); installable via `pip install hooksplit` / `uvx hooksplit` and deployable via Docker.
  3. **TypeScript / Node.js:** Strong web ecosystem, heavier `node_modules` supply-chain surface, and weaker fit with the maintainer's public repositories.
- **Decision:** Option 2 (**Python `>=3.11`** packaged with `hatchling`). Python `3.11` is set as the floor because current `starlette` (`1.10.0`) and `uvicorn` (`0.58.0`) on PyPI require `>=3.11`, and `3.11+` provides `asyncio.TaskGroup` and `tomllib` in the standard library.
- **Consequences:** Fast development velocity, tiny dependency tree, first-class PyPI + Docker distribution, and idiomatic `mcp` integration. Requires explicit thread offloading for synchronous `sqlite3` disk writes.

---

## ADR-003: HTTP Framework (`Starlette` ASGI Direct vs. `FastAPI`)

- **Context:** Webhook gateways live or die by raw byte preservation (`INV-01`). High-level schema frameworks encourage automatic JSON body parsing before route handlers execute, which silently breaks Ed25519 and HMAC-SHA256 verification when whitespace or key ordering differs.
- **Options Considered:**
  1. `FastAPI` + `Pydantic` for all endpoints.
  2. **`Starlette` + `Uvicorn`** directly, using streaming ASGI `request.stream()` on ingestion endpoints and explicit stdlib `dataclasses` / lightweight validation for JSON admin APIs.
- **Decision:** Option 2 (**`Starlette` + `Uvicorn`**).
- **Consequences:** Full low-level control over chunked body size enforcement (`413` before buffering full payload), raw `bytes` capture, WebSocket endpoints for `hooksplit tap`, and Jinja2 template rendering, while cutting transitive dependency bloat.

---

## ADR-004: Primary Storage Engine (Embedded `SQLite 3 WAL` vs. PostgreSQL + Redis)

- **Context:** Existing open-source webhook platforms (`Convoy`, `Svix`, `Hookdeck Outpost`) require running PostgreSQL + Redis (+ message brokers), creating high operational friction and `1–2 GB` idle RAM overhead for solo developers and small teams.
- **Options Considered:**
  1. PostgreSQL + Redis required out of the box.
  2. **Embedded SQLite 3 (`WAL` mode + `FTS5`)** with a serialized single-writer thread and pooled read-only connections, defaulting to `PRAGMA synchronous = FULL` (configurable to `NORMAL`).
- **Decision:** Option 2 (**Embedded SQLite 3 WAL**).
- **Trade-offs & Consequences:**
  - *Pros:* Zero external database containers, single-file volume mount (`/data/hooksplit.db`), built-in `FTS5` payload search, atomic online backup via `sqlite3.Connection.backup()`, and true `fsync` durability before `200 OK` under `synchronous=FULL`.
  - *Cons:* Vertical single-node scaling only (cannot share one SQLite file across multiple horizontal container replicas over NFS). Documented explicitly; storage layer is isolated behind a `Repository` protocol so a future PostgreSQL adapter could be added without rewriting engine logic.

---

## ADR-005: Synchronous vs. Asynchronous Webhook Delivery Modes

- **Context:** Not all third-party webhooks are fire-and-forget. Stripe, GitHub, Shopify, Telegram, and WhatsApp Cloud API expect an immediate `2xx` acknowledgement with asynchronous processing, whereas **Discord Interactions (`type >= 2`)** require a valid Interaction Response JSON payload on the synchronous HTTP response within `3.0 seconds`.
- **Options Considered:**
  1. Support only asynchronous `200 OK` queueing (breaks Discord Slash Commands).
  2. Support explicit per-endpoint `delivery_mode`:
     - `async_queue` (persist -> immediate `200 OK` -> async worker + retries + DLQ).
     - `sync_passthrough` (verify -> persist audit record -> forward synchronously with `2.5s` deadline -> relay downstream status/body to caller -> mirror read-only copy to `tap`).
     - `discord_auto_defer` (verify -> persist -> return `{"type": 5}` deferred ACK immediately -> enqueue payload for async bot worker).
- **Decision:** Option 2 (all three explicit modes).
- **Consequences:** Accurate protocol compliance across both payment/event webhooks and interactive chat bots without magic heuristics.

---

## ADR-006: Local Development Mirroring Transport (Outbound WebSocket Tap vs. Reverse Tunnel / Public Port)

- **Context:** Developers behind NAT, CGNAT, or corporate firewalls need live webhook mirroring to `http://localhost:PORT` without installing `ngrok` or changing provider webhook URLs.
- **Options Considered:**
  1. Require the developer to expose a public tunnel URL (`ngrok`) and register it as a secondary HTTP target on the server.
  2. **Authenticated Outbound WebSocket Tap (`hooksplit tap`):** The CLI opens an outbound TLS WebSocket (`wss://gateway/api/v1/tap/stream`) authenticated with a scoped tap token. The server streams matching events down the socket; the local CLI posts them to `http://localhost:PORT` and reports local status codes back over the socket for display in the developer's terminal/dashboard.
- **Decision:** Option 2 (**Authenticated Outbound WebSocket Tap**).
- **Consequences:** Zero inbound ports or third-party tunnel accounts needed on the developer's laptop; strict read-only isolation from production delivery (`INV-05`).

---

## ADR-007: Web Dashboard Frontend Architecture (Server-Rendered `Jinja2` + Self-Hosted `HTMX` + Static CSS)

- **Context:** Maintaining a separate React/Vite SPA build adds Node.js build requirements, dual-server CORS complexity, and rapid npm dependency decay.
- **Options Considered:**
  1. React / Next.js SPA.
  2. **Server-rendered `Jinja2` templates + bundled local `htmx.min.js` + pre-compiled static CSS** served directly by Starlette (zero external CDN requests).
- **Decision:** Option 2.
- **Consequences:** Ships inside the Python wheel and single Docker stage with zero Node.js runtime dependency, satisfies strict `Content-Security-Policy: default-src 'self'` (`INV-11`), and remains trivial for Python contributors to extend.

---

## ADR-008: Provider Rollout Prioritization

- **Context:** Implementing 15 poorly tested providers in Phase 1 risks subtle cryptographic and protocol bugs.
- **Decision:** Implement a clean `ProviderAdapter` protocol and roll out verified Tier-1 providers covering every distinct cryptographic and handshake pattern:
  1. `generic` (Pass-through or configurable custom header HMAC-SHA256 / bearer token).
  2. `stripe` (Timestamped `Stripe-Signature` `t=...,v1=...` HMAC-SHA256 + 300s replay window).
  3. `github` (`X-Hub-Signature-256` `sha256=<hex>` + `X-GitHub-Delivery` idempotency key).
  4. `whatsapp` (Meta `GET hub.challenge` handshake + `POST X-Hub-Signature-256` HMAC-SHA256).
  5. `telegram` (`X-Telegram-Bot-Api-Secret-Token` constant-time header check + `update_id` extraction).
  6. `discord` (Ed25519 `X-Signature-Ed25519` over `timestamp + raw_body` + signed `type: 1` `PING` + `sync_passthrough` / `discord_auto_defer`).
  7. `shopify` (`X-Shopify-Hmac-Sha256` **Base64** HMAC-SHA256 + `X-Shopify-Webhook-Id`).
  8. `slack` (`X-Slack-Signature` `v0=<hex>` over `v0:{ts}:{raw_body}` + 300s window + signed `url_verification` challenge response).
- **Consequences:** Covers all 8 intended integrations from the specification across two focused phases (Core HMAC/Token providers first, then Challenge/Ed25519/Synchronous providers) with RFC/vendor-accurate byte-level test suites.

---

## ADR-009: License Selection (`MIT`)

- **Context:** Competing webhook gateways (`frain-dev/convoy` under Elastic License 2.0, `hook0` under source-available terms) lost community trust due to non-OSI licensing restrictions. All runtime dependencies (`starlette` BSD-3, `uvicorn` BSD-3, `httpx` BSD-3, `cryptography` Apache-2.0/BSD-3, `jinja2` BSD-3, `argon2-cffi` MIT, `mcp` MIT) are permissive and MIT-compatible.
- **Decision:** **MIT License**.
- **Consequences:** Maximum OSI open-source compatibility, commercial adoption clarity, and friction-free inclusion in `awesome-selfhosted` and corporate stacks.
