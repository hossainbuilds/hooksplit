# Production Deployment Guide

HookSplit is designed for single-node vertical deployment (`1 vCPU / 512 MB–1 GB RAM` VPS) behind a TLS-terminating reverse proxy.

> **Important:** Because HookSplit embeds SQLite in `WAL` mode, mount `/data` on a local block/SSD volume—**never** share a single SQLite database file across multiple containers over NFS/SMB.

---

## 1. Docker Compose Setup

1. Generate your master encryption key and admin credentials:
   ```bash
   pip install hooksplit
   hooksplit init-admin > .env
   chmod 600 .env
   ```
   *(Or run via Docker once built: `docker run --rm ghcr.io/hossainbuilds/hooksplit:latest init-admin --password-stdin <<< "your-strong-password" > .env`)*

2. Start the container (bound to `127.0.0.1:8787` on the host by default):
   ```bash
   docker compose up -d
   curl -fsS http://127.0.0.1:8787/readyz
   ```

### Forwarding to Co-Located Docker Containers

By default, HookSplit's socket-level SSRF guard blocks all RFC1918/private IPs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`). If your production app runs on the same Docker network (e.g., `my-api:8000`), explicitly allowlist that internal `host:port` or CIDR in `.env`:

```ini
HOOKSPLIT_ALLOW_PRIVATE_TARGETS=my-api:8000
```

---

## 2. Caddy Reverse Proxy (Recommended)

Caddy handles automatic Let's Encrypt TLS, preserves raw request bytes, and forwards WebSocket upgrades (`/api/v1/tap/stream`) automatically:

```caddyfile
hooks.yourdomain.com {
    request_body {
        max_size 5MB
    }
    reverse_proxy 127.0.0.1:8787 {
        header_up X-Forwarded-Proto {scheme}
    }
}
```

---

## 3. Nginx Reverse Proxy

Ensure Nginx passes unmodified request bodies and supports WebSocket upgrades for `hooksplit tap`:

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl http2;
    server_name hooks.yourdomain.com;

    ssl_certificate     /etc/letsencrypt/live/hooks.yourdomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/hooks.yourdomain.com/privkey.pem;

    client_max_body_size 5m;

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 3600s;
    }
}
```

---

## 4. Downstream Signature Verification (`downstream_signing_secret`)

Every outbound webhook forwarded by HookSplit carries:
- All original provider headers (excluding hop-by-hop headers) so existing `stripe.Webhook.construct_event(...)` or GitHub verifiers continue working without code changes.
- `X-HookSplit-Event-Id`: Unique sortable event ID (`evt_...`).
- `X-HookSplit-Delivery-Attempt`: Delivery attempt counter (`1`, `2`, ...).
- `X-HookSplit-Replay`: `"true"` on manual replays, `"false"` on scheduled deliveries.
- `X-HookSplit-Signature`: Optional unified `t=<epoch>,v1=<hmac_sha256_hex>` signature when `downstream_signing_secret` is configured on the endpoint.
