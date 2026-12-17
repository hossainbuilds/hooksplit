"""Unit and official vendor test-vector suite for WhatsApp, Shopify, Slack, and Discord adapters."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hooksplit.providers import (
    DiscordProviderAdapter,
    HeaderMap,
    ShopifyProviderAdapter,
    SlackProviderAdapter,
    WhatsAppProviderAdapter,
)
from hooksplit.storage import EndpointSecrets


def test_whatsapp_handshake_xss_safety_and_post_hmac() -> None:
    adapter = WhatsAppProviderAdapter()
    secrets = EndpointSecrets(
        signing_secret="meta_app_secret_9988",
        verify_token="my_verify_tok_123",
    )

    # Valid GET hub.challenge (including XSS string) returns plain text + CSP default-src 'none'
    xss_challenge = "<script>fetch('/api/v1/tokens')</script>"
    hs = adapter.handle_handshake(
        method="GET",
        query_params={
            "hub.mode": "subscribe",
            "hub.verify_token": "my_verify_tok_123",
            "hub.challenge": xss_challenge,
        },
        headers=HeaderMap([]),
        raw_body=b"",
        secrets=secrets,
        now_epoch=1_740_000_000,
    )
    assert hs is not None
    assert hs.status_code == 200
    assert hs.content_type == "text/plain; charset=utf-8"
    assert hs.body == xss_challenge.encode("utf-8")
    assert hs.headers.get("Content-Security-Policy") == "default-src 'none'"

    # Wrong verify_token or wrong hub.mode -> 403
    bad_hs = adapter.handle_handshake(
        method="GET",
        query_params={
            "hub.mode": "subscribe",
            "hub.verify_token": "wrong_token",
            "hub.challenge": "12345",
        },
        headers=HeaderMap([]),
        raw_body=b"",
        secrets=secrets,
        now_epoch=1_740_000_000,
    )
    assert bad_hs is not None and bad_hs.status_code == 403

    # Oversized >512-char challenge -> 400
    huge_hs = adapter.handle_handshake(
        method="GET",
        query_params={
            "hub.mode": "subscribe",
            "hub.verify_token": "my_verify_tok_123",
            "hub.challenge": "C" * 600,
        },
        headers=HeaderMap([]),
        raw_body=b"",
        secrets=secrets,
        now_epoch=1_740_000_000,
    )
    assert huge_hs is not None and huge_hs.status_code == 400

    # Valid POST X-Hub-Signature-256 + metadata extraction
    wa_body = json.dumps(
        {
            "object": "whatsapp_business_account",
            "entry": [
                {
                    "id": "101",
                    "changes": [
                        {
                            "field": "messages",
                            "value": {
                                "messages": [
                                    {
                                        "id": "wamid.HBgM88017",
                                        "from": "8801700000000",
                                        "type": "text",
                                    }
                                ]
                            },
                        }
                    ],
                }
            ],
        }
    ).encode("utf-8")
    sig = "sha256=" + hmac.new(b"meta_app_secret_9988", wa_body, hashlib.sha256).hexdigest()

    assert (
        adapter.verify(
            headers=HeaderMap([("X-Hub-Signature-256", sig)]),
            raw_body=wa_body,
            secrets=secrets,
            now_epoch=1_740_000_000,
        ).is_valid
        is True
    )
    meta = adapter.extract_metadata(headers=HeaderMap([]), raw_body=wa_body)
    assert meta.provider_event_id == "wamid.HBgM88017"
    assert meta.provider_event_type == "message.text"

    # WhatsApp delivery status metadata & negative verification branches
    st_body = json.dumps(
        {
            "entry": [
                {
                    "changes": [
                        {
                            "field": "messages",
                            "value": {"statuses": [{"id": "wamid.st1", "status": "read"}]},
                        }
                    ]
                }
            ]
        }
    ).encode("utf-8")
    st_meta = adapter.extract_metadata(headers=HeaderMap([]), raw_body=st_body)
    assert st_meta.provider_event_id == "wamid.st1"
    assert st_meta.provider_event_type == "status.read"
    assert (
        adapter.verify(
            headers=HeaderMap([("X-Hub-Signature-256", sig), ("X-Hub-Signature-256", sig)]),
            raw_body=wa_body,
            secrets=secrets,
            now_epoch=1_740_000_000,
        ).error_code
        == "ambiguous_duplicate_signature_header"
    )
    assert (
        adapter.verify(
            headers=HeaderMap([("X-Hub-Signature-256", "sha1=1234")]),
            raw_body=wa_body,
            secrets=secrets,
            now_epoch=1_740_000_000,
        ).error_code
        == "malformed_signature_prefix"
    )


def test_shopify_base64_hmac_and_negatives() -> None:
    adapter = ShopifyProviderAdapter()
    secrets = EndpointSecrets(signing_secret="shpss_shopify_client_secret")
    raw_body = b'{"id": 99123, "total_price": "49.99"}'

    raw_digest = hmac.new(b"shpss_shopify_client_secret", raw_body, hashlib.sha256).digest()
    valid_b64 = base64.b64encode(raw_digest).decode("ascii")
    wrong_hex = raw_digest.hex()

    assert (
        adapter.verify(
            headers=HeaderMap([("X-Shopify-Hmac-Sha256", valid_b64)]),
            raw_body=raw_body,
            secrets=secrets,
            now_epoch=1_740_000_000,
        ).is_valid
        is True
    )

    # Hex digest instead of Base64 must fail cleanly as malformed_signature_format
    hex_attempt = adapter.verify(
        headers=HeaderMap([("X-Shopify-Hmac-Sha256", wrong_hex)]),
        raw_body=raw_body,
        secrets=secrets,
        now_epoch=1_740_000_000,
    )
    assert hex_attempt.is_valid is False
    assert hex_attempt.error_code == "malformed_signature_format"

    # Non-Base64 characters rejected without exception
    assert (
        adapter.verify(
            headers=HeaderMap([("X-Shopify-Hmac-Sha256", "not-valid-base64!!!")]),
            raw_body=raw_body,
            secrets=secrets,
            now_epoch=1_740_000_000,
        ).error_code
        == "malformed_signature_format"
    )

    meta = adapter.extract_metadata(
        headers=HeaderMap(
            [
                ("X-Shopify-Webhook-Id", "b54557e4-49c0-452a"),
                ("X-Shopify-Topic", "orders/paid"),
            ]
        ),
        raw_body=raw_body,
    )
    assert meta.provider_event_id == "b54557e4-49c0-452a"
    assert meta.provider_event_type == "orders/paid"


def test_slack_official_documentation_vector_and_signed_url_verification() -> None:
    # Official Slack documentation vector:
    # https://api.slack.com/authentication/verifying-requests-from-slack
    adapter = SlackProviderAdapter(tolerance_seconds=300)
    slack_secret = "8f742231b10e8888abcd99yyyzzz85a5"
    secrets = EndpointSecrets(signing_secret=slack_secret)
    ts = 1_531_420_618
    raw_form_body = (
        b"token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow"
        b"&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner"
        b"&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com"
        b"%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN"
        b"&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c"
    )
    official_sig = "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503"

    hdrs = HeaderMap(
        [
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("X-Slack-Request-Timestamp", str(ts)),
            ("X-Slack-Signature", official_sig),
        ]
    )
    assert adapter.verify(
        headers=hdrs, raw_body=raw_form_body, secrets=secrets, now_epoch=ts
    ).is_valid
    assert (
        adapter.verify(
            headers=hdrs, raw_body=raw_form_body, secrets=secrets, now_epoch=ts + 301
        ).error_code
        == "signature_timestamp_expired"
    )

    meta = adapter.extract_metadata(headers=hdrs, raw_body=raw_form_body)
    assert meta.provider_event_type == "slash_command:/webhook-collect"

    # Slack url_verification MUST reject unsigned challenge (INV-07 / T-06)
    challenge_body = json.dumps(
        {"type": "url_verification", "challenge": "slack_chal_token_99"}
    ).encode("utf-8")
    unsigned_hs = adapter.handle_handshake(
        method="POST",
        query_params={},
        headers=HeaderMap([("Content-Type", "application/json")]),
        raw_body=challenge_body,
        secrets=secrets,
        now_epoch=ts,
    )
    assert unsigned_hs is not None and unsigned_hs.status_code == 401

    # Validly signed url_verification echoes {"challenge": "..."}
    chal_sig = (
        "v0="
        + hmac.new(
            slack_secret.encode(),
            f"v0:{ts}:".encode("ascii") + challenge_body,
            hashlib.sha256,
        ).hexdigest()
    )
    valid_hs = adapter.handle_handshake(
        method="POST",
        query_params={},
        headers=HeaderMap(
            [
                ("X-Slack-Request-Timestamp", str(ts)),
                ("X-Slack-Signature", chal_sig),
            ]
        ),
        raw_body=challenge_body,
        secrets=secrets,
        now_epoch=ts,
    )
    assert valid_hs is not None
    assert valid_hs.status_code == 200
    assert json.loads(valid_hs.body.decode("utf-8")) == {"challenge": "slack_chal_token_99"}

    # Slack Events API JSON & interactive payload=<json> metadata + negative headers
    ev_json = b'{"type":"event_callback","event_id":"Ev01ABC","event":{"type":"app_mention"}}'
    ev_meta = adapter.extract_metadata(
        headers=HeaderMap([("Content-Type", "application/json")]), raw_body=ev_json
    )
    assert ev_meta.provider_event_id == "Ev01ABC"
    assert ev_meta.provider_event_type == "app_mention"

    inter_form = b"payload=%7B%22type%22%3A%22block_actions%22%2C%22trigger_id%22%3A%22trig_1%22%7D"
    inter_meta = adapter.extract_metadata(
        headers=HeaderMap([("Content-Type", "application/x-www-form-urlencoded")]),
        raw_body=inter_form,
    )
    assert inter_meta.provider_event_id == "trig_1"
    assert inter_meta.provider_event_type == "block_actions"

    assert (
        adapter.verify(
            headers=HeaderMap(
                [
                    ("X-Slack-Request-Timestamp", "not-int"),
                    ("X-Slack-Signature", official_sig),
                ]
            ),
            raw_body=raw_form_body,
            secrets=secrets,
            now_epoch=ts,
        ).error_code
        == "invalid_signature_timestamp"
    )
    assert (
        adapter.verify(
            headers=HeaderMap(
                [
                    ("X-Slack-Request-Timestamp", str(ts)),
                    ("X-Slack-Signature", "v1=1234"),
                ]
            ),
            raw_body=raw_form_body,
            secrets=secrets,
            now_epoch=ts,
        ).error_code
        == "malformed_signature_prefix"
    )


def test_discord_ed25519_verification_and_negative_ping_probes() -> None:
    adapter = DiscordProviderAdapter(tolerance_seconds=300)
    priv_key = Ed25519PrivateKey.generate()
    pub_hex = priv_key.public_key().public_bytes_raw().hex()
    secrets = EndpointSecrets(public_key_hex=pub_hex)

    assert adapter.validate_secrets_config(secrets, reject_invalid_sig=True) is None
    assert (
        adapter.validate_secrets_config(
            EndpointSecrets(public_key_hex="not-hex"), reject_invalid_sig=True
        )
        is not None
    )

    ts = 1_740_000_000
    ping_body = b'{"id":"111","type":1}'
    ping_sig = priv_key.sign(f"{ts}".encode("ascii") + ping_body).hex()

    # Valid signed PING -> 200 {"type":1}
    hs_ok = adapter.handle_handshake(
        method="POST",
        query_params={},
        headers=HeaderMap(
            [
                ("X-Signature-Ed25519", ping_sig),
                ("X-Signature-Timestamp", str(ts)),
            ]
        ),
        raw_body=ping_body,
        secrets=secrets,
        now_epoch=ts,
    )
    assert hs_ok is not None
    assert hs_ok.status_code == 200
    assert hs_ok.body == b'{"type":1}'

    # Discord negative security probe: forged signature on PING MUST return 401!
    forged_sig = ("00" if not ping_sig.startswith("00") else "ff") + ping_sig[2:]
    hs_bad = adapter.handle_handshake(
        method="POST",
        query_params={},
        headers=HeaderMap(
            [
                ("X-Signature-Ed25519", forged_sig),
                ("X-Signature-Timestamp", str(ts)),
            ]
        ),
        raw_body=ping_body,
        secrets=secrets,
        now_epoch=ts,
    )
    assert hs_bad is not None
    assert hs_bad.status_code == 401

    # Slash command interaction (type 2) returns None from handle_handshake and passes verify()
    cmd_body = b'{"id":"inter_99","type":2,"data":{"name":"deploy"}}'
    cmd_sig = priv_key.sign(f"{ts}".encode("ascii") + cmd_body).hex()
    cmd_hdrs = HeaderMap(
        [
            ("X-Signature-Ed25519", cmd_sig),
            ("X-Signature-Timestamp", str(ts)),
        ]
    )
    assert (
        adapter.handle_handshake(
            method="POST",
            query_params={},
            headers=cmd_hdrs,
            raw_body=cmd_body,
            secrets=secrets,
            now_epoch=ts,
        )
        is None
    )
    assert adapter.verify(
        headers=cmd_hdrs, raw_body=cmd_body, secrets=secrets, now_epoch=ts
    ).is_valid
    meta = adapter.extract_metadata(headers=cmd_hdrs, raw_body=cmd_body)
    assert meta.provider_event_id == "inter_99"
    assert meta.provider_event_type == "application_command:deploy"

    # Discord expired timestamp & malformed hex signature rejected cleanly
    assert (
        adapter.verify(
            headers=cmd_hdrs, raw_body=cmd_body, secrets=secrets, now_epoch=ts + 301
        ).error_code
        == "signature_timestamp_expired"
    )
    assert (
        adapter.verify(
            headers=HeaderMap(
                [("X-Signature-Ed25519", "zz" * 64), ("X-Signature-Timestamp", str(ts))]
            ),
            raw_body=cmd_body,
            secrets=secrets,
            now_epoch=ts,
        ).error_code
        == "malformed_signature_format"
    )
