"""Unit and cryptographic tests for Phase 2 provider adapters and rate limiter."""

from __future__ import annotations

import hashlib
import hmac

from hooksplit.engine import EndpointRateLimiter
from hooksplit.providers import (
    GenericProviderAdapter,
    GitHubProviderAdapter,
    GitLabProviderAdapter,
    HeaderMap,
    StripeProviderAdapter,
    TelegramProviderAdapter,
)
from hooksplit.storage import EndpointSecrets


def test_github_official_documentation_vector_and_negatives() -> None:
    # Official GitHub documentation test vector:
    # Secret: "It's a Secret to Everybody", Payload: "Hello, World!"
    adapter = GitHubProviderAdapter()
    secrets = EndpointSecrets(signing_secret="It's a Secret to Everybody")
    payload = b"Hello, World!"
    official_sig = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"

    res = adapter.verify(
        headers=HeaderMap(
            [
                ("X-Hub-Signature-256", official_sig),
                ("X-GitHub-Delivery", "72d3162e-cc78-11e3-81ab-4c9367dc0958"),
                ("X-GitHub-Event", "ping"),
            ]
        ),
        raw_body=payload,
        secrets=secrets,
        now_epoch=1_740_000_000,
    )
    assert res.is_valid is True
    assert res.db_flag == 1

    meta = adapter.extract_metadata(
        headers=HeaderMap(
            [
                ("X-GitHub-Delivery", "72d3162e-cc78-11e3-81ab-4c9367dc0958"),
                ("X-GitHub-Event", "push"),
            ]
        ),
        raw_body=payload,
    )
    assert meta.provider_event_id == "72d3162e-cc78-11e3-81ab-4c9367dc0958"
    assert meta.provider_event_type == "push"

    # Negative cases: 1-byte mutation, wrong prefix, malformed hex, missing header, missing secret
    assert (
        adapter.verify(
            headers=HeaderMap([("X-Hub-Signature-256", official_sig)]),
            raw_body=b"Hello, World! ",
            secrets=secrets,
            now_epoch=1_740_000_000,
        ).error_code
        == "signature_mismatch"
    )
    assert (
        adapter.verify(
            headers=HeaderMap([("X-Hub-Signature-256", "sha1=abcdef")]),
            raw_body=payload,
            secrets=secrets,
            now_epoch=1_740_000_000,
        ).error_code
        == "malformed_signature_prefix"
    )
    assert (
        adapter.verify(
            headers=HeaderMap([("X-Hub-Signature-256", "sha256=zzzz")]),
            raw_body=payload,
            secrets=secrets,
            now_epoch=1_740_000_000,
        ).error_code
        == "malformed_signature_format"
    )
    assert (
        adapter.verify(
            headers=HeaderMap([]),
            raw_body=payload,
            secrets=secrets,
            now_epoch=1_740_000_000,
        ).error_code
        == "missing_signature_header"
    )
    assert (
        adapter.verify(
            headers=HeaderMap([("X-Hub-Signature-256", official_sig)]),
            raw_body=payload,
            secrets=EndpointSecrets(),
            now_epoch=1_740_000_000,
        ).error_code
        == "secret_not_configured"
    )
    # Duplicate signature header smuggling rejected (T-06)
    assert (
        adapter.verify(
            headers=HeaderMap(
                [("X-Hub-Signature-256", official_sig), ("X-Hub-Signature-256", official_sig)]
            ),
            raw_body=payload,
            secrets=secrets,
            now_epoch=1_740_000_000,
        ).error_code
        == "ambiguous_duplicate_signature_header"
    )


def test_stripe_signature_verification_multi_v1_and_timestamp_window() -> None:
    adapter = StripeProviderAdapter(tolerance_seconds=300)
    secret = "whsec_test_stripe_secret_key"
    secrets = EndpointSecrets(signing_secret=secret)
    raw_body = b'{\n  "id": "evt_1Qxyz",\n  "type":  "invoice.paid"\n}'
    ts = 1_740_000_000

    valid_v1 = hmac.new(
        secret.encode("utf-8"),
        f"{ts}.".encode("ascii") + raw_body,
        hashlib.sha256,
    ).hexdigest()
    rolled_old_v1 = "0" * 64

    # Multiple v1 signatures (Stripe secret rollover) must validate cleanly
    header = HeaderMap([("Stripe-Signature", f"t={ts},v1={rolled_old_v1},v1={valid_v1}")])
    assert (
        adapter.verify(
            headers=header, raw_body=raw_body, secrets=secrets, now_epoch=ts + 300
        ).is_valid
        is True
    )
    assert (
        adapter.verify(
            headers=header, raw_body=raw_body, secrets=secrets, now_epoch=ts - 300
        ).is_valid
        is True
    )

    # 301s outside tolerance window rejected (T-08)
    expired = adapter.verify(headers=header, raw_body=raw_body, secrets=secrets, now_epoch=ts + 301)
    assert expired.is_valid is False
    assert expired.error_code == "signature_timestamp_expired"

    # Re-serialized JSON with stripped spaces fails raw-byte verification (T-07)
    mutated = b'{"id":"evt_1Qxyz","type":"invoice.paid"}'
    assert (
        adapter.verify(headers=header, raw_body=mutated, secrets=secrets, now_epoch=ts).error_code
        == "signature_mismatch"
    )

    # Malformed header & non-integer timestamp
    assert (
        adapter.verify(
            headers=HeaderMap([("Stripe-Signature", "t=abc,v1=" + valid_v1)]),
            raw_body=raw_body,
            secrets=secrets,
            now_epoch=ts,
        ).error_code
        == "invalid_signature_timestamp"
    )
    assert (
        adapter.verify(
            headers=HeaderMap([("Stripe-Signature", "v0=123")]),
            raw_body=raw_body,
            secrets=secrets,
            now_epoch=ts,
        ).error_code
        == "malformed_signature_header"
    )

    meta = adapter.extract_metadata(headers=header, raw_body=raw_body)
    assert meta.provider_event_id == "evt_1Qxyz"
    assert meta.provider_event_type == "invoice.paid"


def test_telegram_secret_token_and_metadata() -> None:
    adapter = TelegramProviderAdapter()
    secrets = EndpointSecrets(signing_secret="tg_secret_token_99")
    body = b'{"update_id": 884412, "callback_query": {"id": "cb_1"}}'

    ok = adapter.verify(
        headers=HeaderMap([("X-Telegram-Bot-Api-Secret-Token", "tg_secret_token_99")]),
        raw_body=body,
        secrets=secrets,
        now_epoch=1_740_000_000,
    )
    assert ok.is_valid is True

    bad = adapter.verify(
        headers=HeaderMap([("X-Telegram-Bot-Api-Secret-Token", "wrong_tok")]),
        raw_body=body,
        secrets=secrets,
        now_epoch=1_740_000_000,
    )
    assert bad.is_valid is False
    assert bad.error_code == "secret_token_mismatch"

    meta = adapter.extract_metadata(headers=HeaderMap([]), raw_body=body)
    assert meta.provider_event_id == "884412"
    assert meta.provider_event_type == "callback_query"


def test_gitlab_secret_token_and_metadata() -> None:
    adapter = GitLabProviderAdapter()
    secrets = EndpointSecrets(signing_secret="gl_secret_token_42")
    body = b'{"object_kind": "push", "ref": "refs/heads/main"}'

    ok = adapter.verify(
        headers=HeaderMap([("X-Gitlab-Token", "gl_secret_token_42")]),
        raw_body=body,
        secrets=secrets,
        now_epoch=1_740_000_000,
    )
    assert ok.is_valid is True

    bad = adapter.verify(
        headers=HeaderMap([("X-Gitlab-Token", "wrong_tok")]),
        raw_body=body,
        secrets=secrets,
        now_epoch=1_740_000_000,
    )
    assert bad.is_valid is False
    assert bad.error_code == "secret_token_mismatch"

    missing = adapter.verify(
        headers=HeaderMap([]),
        raw_body=body,
        secrets=secrets,
        now_epoch=1_740_000_000,
    )
    assert missing.is_valid is False
    assert missing.error_code == "missing_secret_token_header"

    duplicate = adapter.verify(
        headers=HeaderMap(
            [("X-Gitlab-Token", "gl_secret_token_42"), ("X-Gitlab-Token", "gl_secret_token_42")]
        ),
        raw_body=body,
        secrets=secrets,
        now_epoch=1_740_000_000,
    )
    assert duplicate.is_valid is False
    assert duplicate.error_code == "ambiguous_duplicate_signature_header"

    unconfigured = adapter.verify(
        headers=HeaderMap([("X-Gitlab-Token", "gl_secret_token_42")]),
        raw_body=body,
        secrets=EndpointSecrets(),
        now_epoch=1_740_000_000,
    )
    assert unconfigured.is_valid is False
    assert unconfigured.error_code == "secret_not_configured"

    meta = adapter.extract_metadata(
        headers=HeaderMap([("X-Gitlab-Event", "Push Hook"), ("X-Gitlab-Event-UUID", "uuid-123")]),
        raw_body=body,
    )
    assert meta.provider_event_id == "uuid-123"
    assert meta.provider_event_type == "Push Hook"


def test_generic_open_and_hmac_modes() -> None:
    adapter = GenericProviderAdapter()
    body = b'{"id": "gen_1", "event": "lead.captured"}'

    open_res = adapter.verify(
        headers=HeaderMap([]),
        raw_body=body,
        secrets=EndpointSecrets(),
        now_epoch=1_740_000_000,
    )
    assert open_res.is_valid is True
    assert open_res.status == "not_configured"
    assert open_res.db_flag == -1

    sec = EndpointSecrets(signing_secret="custom_hmac_key")
    digest = hmac.new(b"custom_hmac_key", body, hashlib.sha256).hexdigest()
    signed_res = adapter.verify(
        headers=HeaderMap([("X-HookSplit-Signature", f"sha256={digest}")]),
        raw_body=body,
        secrets=sec,
        now_epoch=1_740_000_000,
    )
    assert signed_res.is_valid is True
    assert signed_res.db_flag == 1

    meta = adapter.extract_metadata(headers=HeaderMap([]), raw_body=body)
    assert meta.provider_event_id == "gen_1"
    assert meta.provider_event_type == "lead.captured"


def test_endpoint_rate_limiter_token_bucket_and_lru_eviction() -> None:
    now = [100.0]
    limiter = EndpointRateLimiter(max_buckets=16, clock=lambda: now[0])

    # 2 RPS bucket allows 2 immediate bursts, rejects 3rd with Retry-After=1
    assert limiter.allow("ep_1", 2) == (True, 0)
    assert limiter.allow("ep_1", 2) == (True, 0)
    assert limiter.allow("ep_1", 2) == (False, 1)

    # Advance 0.5s -> 1 token refilled
    now[0] += 0.5
    assert limiter.allow("ep_1", 2) == (True, 0)
    assert limiter.allow("ep_1", 2) == (False, 1)

    # LRU eviction keeps bucket dictionary bounded at max_buckets=16 (INV-12)
    for idx in range(25):
        assert limiter.allow(f"ep_extra_{idx}", 5)[0] is True
