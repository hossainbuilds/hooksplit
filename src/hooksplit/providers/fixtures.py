"""Offline cryptographically signed webhook fixture generator and sender for all 8 providers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, cast
from urllib.parse import urlencode, urlsplit

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hooksplit.crypto import generate_id
from hooksplit.exceptions import ConfigError
from hooksplit.network import validate_loopback_only_url
from hooksplit.storage.models import VALID_PROVIDERS, ProviderName

_SAFE_EVENT_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9_.:/-]{0,63}$")
_TIMESTAMPED_PROVIDERS: frozenset[str] = frozenset({"stripe", "slack", "discord"})

DEFAULT_FIXTURE_SECRET = "hooksplit_test_secret"  # noqa: S105 - offline local simulator key

AVAILABLE_FIXTURES: dict[ProviderName, tuple[str, ...]] = {
    "stripe": (
        "payment_intent.succeeded",
        "checkout.session.completed",
        "invoice.payment_failed",
    ),
    "github": (
        "push",
        "pull_request.opened",
        "ping",
    ),
    "gitlab": (
        "push",
        "merge_request",
    ),
    "telegram": (
        "message.text",
        "callback_query",
    ),
    "whatsapp": (
        "message.text",
        "status.delivered",
    ),
    "shopify": (
        "orders/paid",
        "orders/create",
        "app/uninstalled",
    ),
    "slack": (
        "app_mention",
        "message.channels",
        "slash_command",
    ),
    "discord": (
        "application_command",
        "message_component",
        "autocomplete",
        "ping",
    ),
    "generic": (
        "webhook.test",
        "order.updated",
    ),
}


@dataclass(frozen=True, slots=True)
class GeneratedFixture:
    """Immutable signed webhook request ready for HTTP transmission or unit verification."""

    provider: ProviderName
    event_type: str
    http_method: str
    headers: tuple[tuple[str, str], ...]
    raw_body: bytes
    provider_event_id: str
    signature_timestamp: int
    public_key_hex: str | None = None


@dataclass(frozen=True, slots=True)
class TriggerDeliveryResult:
    """HTTP response summary from sending a simulated webhook fixture."""

    attempt_index: int
    target_url: str
    status_code: int
    duration_ms: int
    response_body_preview: str


def parse_fixture_spec(spec: str) -> tuple[ProviderName, str]:
    """Parse '<provider>' or '<provider>:<event_type>' with strict traversal guard (T-14)."""
    cleaned = spec.strip()
    if not cleaned or ".." in cleaned or "\\" in cleaned or "\x00" in cleaned:
        raise ConfigError(f"Invalid fixture specification {spec!r}")

    prov_part, sep, event_part = cleaned.partition(":")
    prov = prov_part.strip().lower()
    if prov not in VALID_PROVIDERS:
        raise ConfigError(
            f"Unsupported provider {prov!r}; valid providers: {', '.join(sorted(VALID_PROVIDERS))}"
        )
    provider = cast(ProviderName, prov)

    if not sep or not event_part.strip():
        return provider, AVAILABLE_FIXTURES[provider][0]

    ev_type = event_part.strip().lower()
    if not _SAFE_EVENT_TYPE_RE.match(ev_type):
        raise ConfigError(
            f"Invalid fixture event_type {event_part!r}; must match [a-z0-9_.:/-] without '..'"
        )
    return provider, ev_type


def derive_discord_test_keypair(
    seed: str = DEFAULT_FIXTURE_SECRET,
) -> tuple[Ed25519PrivateKey, str]:
    """Derive a deterministic Ed25519 keypair from a hex seed or passphrase for Discord fixtures."""
    cleaned = seed.strip()
    if len(cleaned) == 64 and all(c in "0123456789abcdefABCDEF" for c in cleaned):
        raw_seed = bytes.fromhex(cleaned)
    else:
        raw_seed = hashlib.sha256(cleaned.encode("utf-8")).digest()
    priv = Ed25519PrivateKey.from_private_bytes(raw_seed)
    pub_hex = priv.public_key().public_bytes_raw().hex()
    return priv, pub_hex


def _apply_dot_overrides(doc: dict[str, Any], overrides: Mapping[str, str]) -> None:
    for raw_path, raw_val in overrides.items():
        parts = [p.strip() for p in raw_path.strip().split(".") if p.strip()]
        if not parts or len(parts) > 16:
            raise ConfigError(f"Invalid fixture override path {raw_path!r}")
        cur: Any = doc
        for seg in parts[:-1]:
            if not isinstance(cur, dict):
                raise ConfigError(f"Cannot set nested key on non-object at {raw_path!r}")
            nxt = cur.get(seg)
            if not isinstance(nxt, dict):
                nxt = {}
                cur[seg] = nxt
            cur = nxt
        if not isinstance(cur, dict):
            raise ConfigError(f"Cannot set override key at {raw_path!r}")
        leaf = parts[-1]
        if raw_val.lower() == "true":
            cur[leaf] = True
        elif raw_val.lower() == "false":
            cur[leaf] = False
        elif raw_val.isdigit():
            cur[leaf] = int(raw_val)
        else:
            cur[leaf] = raw_val


def _corrupt_hex(hex_digest: str) -> str:
    prefix = "ff" if not hex_digest.lower().startswith("ff") else "00"
    return prefix + hex_digest[2:]


def _build_payload_and_meta(
    provider: ProviderName,
    event_type: str,
    *,
    event_id: str,
    ts: int,
    overrides: Mapping[str, str] | None,
) -> tuple[bytes, str, dict[str, str]]:
    """Construct vendor-realistic raw body, Content-Type, and provider metadata headers."""
    extra_headers: dict[str, str] = {}
    doc: dict[str, Any]

    if provider == "stripe":
        doc = {
            "id": f"evt_sim_{event_id[-12:]}",
            "object": "event",
            "api_version": "2024-12-18.acacia",
            "created": ts,
            "livemode": False,
            "type": event_type,
            "data": {
                "object": {
                    "id": f"pi_sim_{event_id[-10:]}",
                    "object": "payment_intent",
                    "amount": 4900,
                    "currency": "usd",
                    "status": "succeeded"
                    if "failed" not in event_type
                    else "requires_payment_method",
                }
            },
        }
    elif provider == "github":
        gh_event = event_type.split(".", 1)[0]
        extra_headers["X-GitHub-Event"] = gh_event
        extra_headers["X-GitHub-Delivery"] = f"sim-{event_id}"
        doc = {
            "action": event_type.split(".", 1)[1] if "." in event_type else "pushed",
            "ref": "refs/heads/main",
            "repository": {"full_name": "hossainbuilds/hooksplit", "private": False},
            "sender": {"login": "hooksplit-simulator"},
        }
    elif provider == "gitlab":
        gl_event = "Merge Request Hook" if event_type == "merge_request" else "Push Hook"
        extra_headers["X-Gitlab-Event"] = gl_event
        extra_headers["X-Gitlab-Event-UUID"] = f"sim-{event_id}"
        doc = {
            "object_kind": event_type,
            "ref": "refs/heads/main",
            "project": {"path_with_namespace": "hossainbuilds/hooksplit"},
        }
    elif provider == "telegram":
        update_num = ts % 1_000_000_000
        if event_type == "callback_query":
            doc = {
                "update_id": update_num,
                "callback_query": {
                    "id": f"cbq_{event_id[-8:]}",
                    "from": {"id": 100200300, "first_name": "Dev"},
                    "data": "confirm_order:42",
                },
            }
        else:
            doc = {
                "update_id": update_num,
                "message": {
                    "message_id": 42,
                    "date": ts,
                    "chat": {"id": 100200300, "type": "private"},
                    "text": "/status simulated telegram webhook",
                },
            }
    elif provider == "whatsapp":
        msg_id = f"wamid.SIM{event_id[-12:]}"
        if event_type.startswith("status."):
            st_name = event_type.split(".", 1)[1]
            value_obj: dict[str, Any] = {
                "messaging_product": "whatsapp",
                "statuses": [{"id": msg_id, "status": st_name, "timestamp": str(ts)}],
            }
        else:
            value_obj = {
                "messaging_product": "whatsapp",
                "contacts": [{"wa_id": "8801700000000", "profile": {"name": "Simulated Buyer"}}],
                "messages": [
                    {
                        "id": msg_id,
                        "from": "8801700000000",
                        "timestamp": str(ts),
                        "type": "text",
                        "text": {"body": "Hello from HookSplit trigger"},
                    }
                ],
            }
        doc = {
            "object": "whatsapp_business_account",
            "entry": [{"id": "1099887766", "changes": [{"field": "messages", "value": value_obj}]}],
        }
    elif provider == "shopify":
        extra_headers["X-Shopify-Topic"] = event_type
        extra_headers["X-Shopify-Webhook-Id"] = f"shop-sim-{event_id}"
        extra_headers["X-Shopify-Shop-Domain"] = "demo-shop.myshopify.com"
        doc = {
            "id": 820982911946154508,
            "email": "customer@example.com",
            "currency": "USD",
            "total_price": "79.00",
            "financial_status": "paid",
        }
    elif provider == "slack":
        if event_type == "slash_command":
            if overrides:
                raise ConfigError(
                    "JSON dot-path overrides are not supported on form-encoded Slack slash_command"
                )
            form_bytes = urlencode(
                {
                    "team_id": "TSIM001",
                    "channel_id": "CSIM001",
                    "user_id": "USIM001",
                    "command": "/deploy",
                    "text": "staging",
                    "trigger_id": f"trig_{event_id}",
                }
            ).encode("utf-8")
            return form_bytes, "application/x-www-form-urlencoded", extra_headers
        inner_type = event_type.split(".", 1)[0]
        doc = {
            "token": "sim_verification_placeholder",
            "team_id": "TSIM001",
            "event_id": f"EvSIM{event_id[-10:]}",
            "event_time": ts,
            "type": "event_callback",
            "event": {
                "type": inner_type,
                "user": "USIM001",
                "text": "<@UBOT001> status check",
                "channel": "CSIM001",
                "ts": f"{ts}.000100",
            },
        }
    elif provider == "discord":
        type_code_map = {
            "ping": 1,
            "application_command": 2,
            "message_component": 3,
            "autocomplete": 4,
            "application_command_autocomplete": 4,
            "modal_submit": 5,
        }
        d_type = type_code_map.get(event_type, 2)
        doc = {
            "id": str(ts * 1000),
            "application_id": "1200000000000000000",
            "type": d_type,
            "version": 1,
            "token": f"discord_interaction_tok_{event_id[-10:]}",
        }
        if d_type != 1:
            doc["data"] = {"id": "1200000000000000001", "name": "status", "type": 1}
    else:
        # generic
        doc = {
            "id": f"gen_{event_id[-12:]}",
            "event": event_type,
            "timestamp": ts,
            "data": {"message": "Simulated generic webhook from HookSplit"},
        }

    if overrides:
        _apply_dot_overrides(doc, overrides)

    raw_bytes = json.dumps(doc, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    provider_ev_id = str(
        extra_headers.get("X-GitHub-Delivery")
        or extra_headers.get("X-Shopify-Webhook-Id")
        or doc.get("id")
        or doc.get("event_id")
        or doc.get("update_id")
        or event_id
    )
    extra_headers["X-HookSplit-Simulated-Id"] = provider_ev_id
    return raw_bytes, "application/json", extra_headers


def build_signed_fixture(
    provider: ProviderName,
    event_type: str | None = None,
    *,
    secret: str = DEFAULT_FIXTURE_SECRET,
    now_epoch: int | None = None,
    overrides: Mapping[str, str] | None = None,
    malformed_sig: bool = False,
    expired_ts: bool = False,
    event_id_seed: str | None = None,
) -> GeneratedFixture:
    """Build a vendor-accurate signed webhook fixture (with optional chaos mutations)."""
    if provider not in VALID_PROVIDERS:
        raise ConfigError(f"Unsupported provider {provider!r}")

    resolved_type = (event_type or AVAILABLE_FIXTURES[provider][0]).strip().lower()
    if not _SAFE_EVENT_TYPE_RE.match(resolved_type) or ".." in resolved_type:
        raise ConfigError(f"Invalid fixture event_type {resolved_type!r}")

    if expired_ts and provider not in _TIMESTAMPED_PROVIDERS:
        raise ConfigError(
            f"Provider {provider!r} does not use timestamped webhook signatures; "
            f"--expired-ts is supported for {', '.join(sorted(_TIMESTAMPED_PROVIDERS))}"
        )

    base_epoch = int(time.time()) if now_epoch is None else now_epoch
    sig_ts = (base_epoch - 3600) if expired_ts else base_epoch
    sim_id = event_id_seed or generate_id("sim", now_ms=base_epoch * 1000)

    raw_body, content_type, meta_hdrs = _build_payload_and_meta(
        provider,
        resolved_type,
        event_id=sim_id,
        ts=sig_ts,
        overrides=overrides,
    )
    sim_ev_id = meta_hdrs.pop("X-HookSplit-Simulated-Id", sim_id)

    headers: list[tuple[str, str]] = [
        ("Content-Type", content_type),
        ("User-Agent", f"HookSplit-Trigger/0.1 ({provider})"),
    ]
    for hk, hv in meta_hdrs.items():
        headers.append((hk, hv))

    pub_key_hex: str | None = None
    sec_bytes = secret.encode("utf-8")

    if provider == "stripe":
        signed_payload = f"{sig_ts}.".encode("ascii") + raw_body
        digest_hex = hmac.new(sec_bytes, signed_payload, hashlib.sha256).hexdigest()
        if malformed_sig:
            digest_hex = _corrupt_hex(digest_hex)
        headers.append(("Stripe-Signature", f"t={sig_ts},v1={digest_hex}"))
    elif provider in {"github", "whatsapp"}:
        digest_hex = hmac.new(sec_bytes, raw_body, hashlib.sha256).hexdigest()
        if malformed_sig:
            digest_hex = _corrupt_hex(digest_hex)
        headers.append(("X-Hub-Signature-256", f"sha256={digest_hex}"))
    elif provider == "telegram":
        tok = f"{secret}_CORRUPTED" if malformed_sig else secret
        headers.append(("X-Telegram-Bot-Api-Secret-Token", tok))
    elif provider == "gitlab":
        tok = f"{secret}_CORRUPTED" if malformed_sig else secret
        headers.append(("X-Gitlab-Token", tok))
    elif provider == "shopify":
        raw_digest = bytearray(hmac.new(sec_bytes, raw_body, hashlib.sha256).digest())
        if malformed_sig:
            raw_digest[0] ^= 0xFF
        b64_sig = base64.b64encode(bytes(raw_digest)).decode("ascii")
        headers.append(("X-Shopify-Hmac-Sha256", b64_sig))
    elif provider == "slack":
        base_str = f"v0:{sig_ts}:".encode("ascii") + raw_body
        digest_hex = hmac.new(sec_bytes, base_str, hashlib.sha256).hexdigest()
        if malformed_sig:
            digest_hex = _corrupt_hex(digest_hex)
        headers.append(("X-Slack-Request-Timestamp", str(sig_ts)))
        headers.append(("X-Slack-Signature", f"v0={digest_hex}"))
    elif provider == "discord":
        priv_key, pub_key_hex = derive_discord_test_keypair(secret)
        sig_hex = priv_key.sign(f"{sig_ts}".encode("ascii") + raw_body).hex()
        if malformed_sig:
            sig_hex = _corrupt_hex(sig_hex)
        headers.append(("X-Signature-Ed25519", sig_hex))
        headers.append(("X-Signature-Timestamp", str(sig_ts)))
    else:
        # generic
        if secret:
            digest_hex = hmac.new(sec_bytes, raw_body, hashlib.sha256).hexdigest()
            if malformed_sig:
                digest_hex = _corrupt_hex(digest_hex)
            headers.append(("X-Webhook-Signature", f"sha256={digest_hex}"))

    return GeneratedFixture(
        provider=provider,
        event_type=resolved_type,
        http_method="POST",
        headers=tuple(headers),
        raw_body=raw_body,
        provider_event_id=sim_ev_id,
        signature_timestamp=sig_ts,
        public_key_hex=pub_key_hex,
    )


async def send_signed_fixture(
    fixture: GeneratedFixture,
    *,
    target_url: str,
    duplicate: bool = False,
    enforce_loopback_only: bool = False,
    timeout_ms: int = 10_000,
    http_client: httpx.AsyncClient | None = None,
) -> list[TriggerDeliveryResult]:
    """Transmit a generated fixture (once, or twice when duplicate=True) to target_url."""
    if enforce_loopback_only:
        validated_url = validate_loopback_only_url(target_url)
    else:
        cleaned = target_url.strip()
        parsed = urlsplit(cleaned)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ConfigError(
                f"Invalid trigger target URL {target_url!r}; expected http:// or https://"
            )
        validated_url = cleaned

    attempts = 2 if duplicate else 1
    owns_client = http_client is None
    client = http_client if http_client is not None else httpx.AsyncClient()
    results: list[TriggerDeliveryResult] = []

    try:
        for idx in range(1, attempts + 1):
            started = time.perf_counter()
            resp = await client.request(
                method=fixture.http_method,
                url=validated_url,
                headers=list(fixture.headers),
                content=fixture.raw_body,
                timeout=max(0.5, timeout_ms / 1000.0),
                follow_redirects=False,
            )
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            preview = resp.content[:1024].decode("utf-8", errors="replace")
            results.append(
                TriggerDeliveryResult(
                    attempt_index=idx,
                    target_url=validated_url,
                    status_code=resp.status_code,
                    duration_ms=elapsed_ms,
                    response_body_preview=preview,
                )
            )
    finally:
        if owns_client:
            await client.aclose()

    return results
