# Provider Configuration Guide

Every HookSplit endpoint exposes `/in/<slug>` and stores its verification secrets encrypted at rest via `HOOKSPLIT_SECRET_KEY`.

---

## 1. Stripe (`--provider stripe`)

- **Required Secret:** `signing_secret` (Stripe endpoint secret `whsec_...`).
- **Verification:** `Stripe-Signature` header (`t=<epoch>,v1=<hmac_sha256_hex>`). Supports multiple `v1=` signatures during zero-downtime secret rotation and enforces a `±300s` timestamp tolerance window.
- **CLI Example:**
  ```bash
  export STRIPE_WHSEC="whsec_..."
  hooksplit endpoint create \
    --slug stripe-prod \
    --provider stripe \
    --target https://api.example.com/webhooks/stripe \
    --signing-secret-env STRIPE_WHSEC
  ```

---

## 2. GitHub (`--provider github`)

- **Required Secret:** `signing_secret` (GitHub Webhook Secret).
- **Verification:** `X-Hub-Signature-256` (`sha256=<hmac_sha256_hex>`). Indexes `X-GitHub-Delivery` and `X-GitHub-Event`.
- **CLI Example:**
  ```bash
  export GITHUB_WHSEC="your_github_webhook_secret"
  hooksplit endpoint create \
    --slug github-ci \
    --provider github \
    --target https://api.example.com/webhooks/github \
    --signing-secret-env GITHUB_WHSEC
  ```

---

## 3. Meta WhatsApp Cloud API (`--provider whatsapp`)

- **Required Secrets:**
  - `signing_secret`: Meta App Secret (verifies `POST` `X-Hub-Signature-256: sha256=<hex>`).
  - `verify_token`: Custom callback verification string configured in Meta App Dashboard (verifies `GET ?hub.mode=subscribe&hub.verify_token=...&hub.challenge=...` inline without hitting your backend).
- **CLI Example:**
  ```bash
  export META_APP_SECRET="..."
  export META_VERIFY_TOKEN="..."
  hooksplit endpoint create \
    --slug whatsapp-prod \
    --provider whatsapp \
    --target https://bot.example.com/whatsapp \
    --signing-secret-env META_APP_SECRET \
    --verify-token-env META_VERIFY_TOKEN
  ```

---

## 4. Discord Interactions (`--provider discord`)

Discord requires two special protocol behaviors:
1. Answering signed `type: 1` `PING` probes **and** rejecting Discord's negative-signature security probes with `401 Unauthorized` (handled automatically by HookSplit).
2. Returning a valid Interaction Response JSON within **3.0 seconds**.

HookSplit supports two explicit Discord delivery modes:

### Mode A: `sync_passthrough` *(Default for Discord)*
Verifies Ed25519 over `{X-Signature-Timestamp}{raw_body}`, persists the audit event, forwards synchronously to your bot within `timeout_ms <= 2500`, relays your bot's JSON response directly back to Discord, and mirrors a read-only copy to any active `hooksplit tap` sessions.

```bash
hooksplit endpoint create \
  --slug discord-bot \
  --provider discord \
  --delivery-mode sync_passthrough \
  --target https://bot.example.com/discord/interactions \
  --public-key-hex 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

### Mode B: `discord_auto_defer` *(For LLM / Slow Async Slash Commands)*
Immediately returns `{"type": 5}` (`DEFERRED_CHANNEL_MESSAGE_WITH_SOURCE`) to Discord after durable SQLite commit, then delivers the interaction payload asynchronously through the retry-backed queue so your worker can patch `@original` via Discord's webhook token (`type: 4` autocomplete requests are still automatically relayed synchronously).

---

## 5. Telegram Bot API (`--provider telegram`)

- **Required Secret:** `signing_secret` (or `verify_token` fallback) matching Telegram's `setWebhook` `secret_token`.
- **Verification & Downstream Compatibility:** Constant-time check of `X-Telegram-Bot-Api-Secret-Token`. This header is automatically redacted to `[REDACTED]` in SQLite storage, Web UI, `hooksplit tap` frames, `hooksplit mcp` outputs, and localhost replays (`INV-09`). For verified events (`signature_valid = 1`) delivered to the configured production `target_url`, HookSplit restores `X-Telegram-Bot-Api-Secret-Token` from encrypted endpoint secrets in memory so downstream `aiogram`, `python-telegram-bot`, and custom bot handlers continue validating Telegram's header transparently.

---

## 6. Shopify (`--provider shopify`)

- **Required Secret:** `signing_secret` (Shopify App Client Secret / Webhook signing key).
- **Verification:** Strict 32-byte **Base64** `X-Shopify-Hmac-Sha256` verification over raw bytes. Indexes `X-Shopify-Webhook-Id` and `X-Shopify-Topic`.

---

## 7. Slack Events & Interactivity (`--provider slack`)

- **Required Secret:** `signing_secret` (Slack Signing Secret).
- **Verification:** `v0={hmac_sha256_hex}` over `v0:{X-Slack-Request-Timestamp}:{raw_body}` with `±300s` replay window.
- **Setup Handshake:** Automatically verifies the HMAC signature on `{"type": "url_verification"}` **before** echoing `{"challenge": "..."}`. Supports JSON Events API, URL-encoded slash commands, and interactive `payload=<json>` block actions.

---

## 8. Generic Webhooks (`--provider generic`)

- **Optional Secret:** `signing_secret` (verifies `X-Webhook-Signature: sha256=<hex>` or raw `<hex>`). Pass `--allow-unverified` when creating an open internal endpoint without HMAC headers.
