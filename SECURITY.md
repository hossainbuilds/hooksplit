# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Reporting a Vulnerability

**Do not open a public GitHub issue for suspected security vulnerabilities.**

Report security findings privately via GitHub Security Advisories (`https://github.com/hossainbuilds/hooksplit/security/advisories/new`) with:

1. Affected HookSplit version, deployment mode (Docker / Python wheel), and configuration summary.
2. Affected component (e.g., SSRF network backend, provider signature verifier, Web UI session/CSRF, WebSocket Tap, MCP server).
3. Minimal reproduction steps or proof-of-concept payload.
4. Impact assessment.

We aim to acknowledge reports within **72 hours** and coordinate remediation and disclosure credit once a patched release is available.

---

## Built-In Architectural Security Controls

HookSplit is engineered around 12 mandatory invariants ([`DESIGN_INVARIANTS.md`](./DESIGN_INVARIANTS.md)) and a 21-scenario threat model ([`SECURITY_THREAT_MODEL.md`](./SECURITY_THREAT_MODEL.md)):

- **Raw-Byte Cryptographic Integrity (`INV-01`, `INV-02`):** Request streams are capped chunk-by-chunk (`HOOKSPLIT_MAX_BODY_BYTES`, default `5 MiB`) and verified as unmodified raw `bytes` using `hmac.compare_digest` or `Ed25519PublicKey.verify`, rejecting duplicate signature/timestamp headers.
- **Socket-Level SSRF & DNS-Rebinding Defense (`INV-04`):** Outbound deliveries resolve DNS once inside a custom `httpcore.AsyncNetworkBackend`, block loopback, RFC1918 private, link-local, cloud metadata (`169.254.169.254`), CGNAT, multicast, and IPv4-mapped IPv6 private addresses, connect directly to the validated IP literal while preserving TLS SNI, enforce `follow_redirects=False`, and cap downstream response reads at `64 KiB`.
- **Fail-Closed Non-Loopback Startup (`INV-10`):** Binding to `0.0.0.0` or any non-loopback address fails at startup unless `HOOKSPLIT_SECRET_KEY` and either `HOOKSPLIT_ADMIN_PASSWORD_HASH` (Argon2id) or `HOOKSPLIT_ADMIN_TOKEN` are explicitly configured.
- **At-Rest Secret Encryption & Log/MCP Scrubbing (`INV-09`):** Endpoint secrets are encrypted at rest via `Fernet` (`AES-128-CBC + HMAC-SHA256`), never returned by REST/UI/MCP endpoints, and automatically scrubbed from structured logs and MCP outputs.
- **CSWSH-Resistant WebSocket Tap (`T-20`):** `/api/v1/tap/stream` authenticates exclusively via `Authorization: Bearer hst_...` headers (rejecting ambient browser cookies and query-string tokens) and uses bounded `256`-item ring buffers per client.
- **Web Dashboard XSS & CSRF Hardening (`INV-11`, `T-10..T-12`):** Auto-escaped Jinja2 templates (zero `|safe` filters), bundled self-hosted assets, `Content-Security-Policy: default-src 'self'`, `HttpOnly; SameSite=Strict` session cookies, per-IP login rate limiting, and HMAC-SHA256 synchronizer CSRF tokens + `Sec-Fetch-Site`/`Origin` checks.
- **MCP Prompt-Injection Isolation (`T-21`, `INV-06`):** Untrusted webhook text is isolated inside breakout-safe `<untrusted_webhook_payload>` delimiters, and `replay_event_to_localhost` / `trigger_test_fixture` are unconditionally locked to loopback targets (`127.0.0.1` / `::1` / `localhost`).

---

## Operator Production Hardening Checklist

1. Terminate public HTTPS (`TLS 1.2+`) in front of HookSplit using Caddy, Nginx, Traefik, or Cloudflare Tunnel, and bind the Docker port to `127.0.0.1:8787:8787` on the host when running the reverse proxy on the same machine.
2. Generate strong unique credentials with `hooksplit init-admin` and store `HOOKSPLIT_SECRET_KEY` in a secret manager or `0600`-permissioned `.env` file backed up separately from `/data/hooksplit.db`.
3. Issue least-privilege scoped tokens (`--role tap`, `--role mcp_local`, `--role metrics`, `--endpoints <id>`) rather than sharing `HOOKSPLIT_ADMIN_TOKEN` on developer laptops.
4. Keep `HOOKSPLIT_ALLOW_PRIVATE_TARGETS` empty unless forwarding to an explicit internal Docker container hostname/CIDR (e.g., `app-backend:8000`).
