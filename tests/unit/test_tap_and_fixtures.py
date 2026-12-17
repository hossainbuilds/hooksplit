"""Unit tests for WebSocket tap filters, bounded backpressure, and 8-provider signed fixtures."""

from __future__ import annotations

import base64
import json

import httpx
import pytest

from hooksplit.api.auth import AuthPrincipal
from hooksplit.exceptions import ConfigError, SSRFBlockedError
from hooksplit.providers import (
    AVAILABLE_FIXTURES,
    HeaderMap,
    build_signed_fixture,
    get_provider_adapter,
    parse_fixture_spec,
)
from hooksplit.storage import EndpointSecrets
from hooksplit.tap import (
    TapEventEnvelope,
    TapFilterSpec,
    TapHub,
    TapSubscriber,
    build_tap_ws_url,
    forward_tap_frame_to_local,
    parse_cli_where_filters,
)


def test_tap_filter_spec_headers_and_nested_json_dot_paths() -> None:
    hdr_map, json_map = parse_cli_where_filters(
        [
            "entry.0.changes.0.value.messages.0.from=8801700000000",
            "live=true",
            "count=3",
            "header:X-Custom-Source=mobile",
        ],
        ["X-GitHub-Event=push"],
    )
    spec = TapFilterSpec.from_wire(
        endpoints=["wa-prod", "*"],
        header_filters=hdr_map,
        json_path_equals=json_map,
    )
    assert spec.endpoint_slugs == frozenset({"wa-prod"})

    matching_body = json.dumps(
        {
            "live": True,
            "count": 3,
            "entry": [
                {
                    "changes": [
                        {
                            "value": {
                                "messages": [{"from": "8801700000000", "id": "wamid.1"}],
                            }
                        }
                    ]
                }
            ],
        }
    ).encode("utf-8")

    assert spec.matches(
        endpoint_slug="wa-prod",
        headers=[
            ("x-github-event", "push"),
            ("X-Custom-Source", "mobile"),
        ],
        raw_body=matching_body,
    )

    # Wrong endpoint slug
    assert not spec.matches(
        endpoint_slug="other-slug",
        headers=[("x-github-event", "push"), ("x-custom-source", "mobile")],
        raw_body=matching_body,
    )
    # Missing required header
    assert not spec.matches(
        endpoint_slug="wa-prod",
        headers=[("x-github-event", "issue_comment"), ("x-custom-source", "mobile")],
        raw_body=matching_body,
    )
    # Non-JSON body when JSON path filters are active
    assert not spec.matches(
        endpoint_slug="wa-prod",
        headers=[("x-github-event", "push"), ("x-custom-source", "mobile")],
        raw_body=b"not-json",
    )

    with pytest.raises(ConfigError):
        parse_cli_where_filters(["invalid_without_equals"])
    with pytest.raises(ConfigError):
        TapFilterSpec.from_wire(json_path_equals={"a..b": "1"})


@pytest.mark.asyncio()
async def test_tap_subscriber_bounded_ring_buffer_backpressure_and_warning_frame() -> None:
    principal = AuthPrincipal(actor="tok_1", role="tap", scoped_endpoint_ids=None)
    sub = TapSubscriber(
        subscriber_id="tap_1",
        principal=principal,
        filter_spec=TapFilterSpec(),
        max_queue_size=4,
    )

    # Push 10 frames without consuming -> oldest 6 evicted, memory bounded at 4 (INV-12, T-20)
    for i in range(10):
        sub.push_frame({"type": "event", "seq": i})

    assert sub.total_enqueued == 10
    assert sub.total_dropped == 6

    first = await sub.next_frame()
    assert first == {
        "type": "warning",
        "code": "slow_consumer_frames_dropped",
        "dropped_count": 6,
        "total_dropped": 6,
    }

    remaining = [await sub.next_frame() for _ in range(4)]
    assert [f["seq"] for f in remaining] == [6, 7, 8, 9]


def test_tap_hub_scope_isolation_and_header_redaction() -> None:
    hub = TapHub(max_clients=2, max_queue_size=8)
    scoped_sub = hub.register(
        principal=AuthPrincipal(
            actor="tok_scoped",
            role="tap",
            scoped_endpoint_ids=("ep_allowed",),
        ),
        filter_spec=TapFilterSpec(),
    )
    admin_sub = hub.register(
        principal=AuthPrincipal(actor="admin", role="admin", scoped_endpoint_ids=None),
        filter_spec=TapFilterSpec.from_wire(endpoints=["github-prod"]),
    )
    assert scoped_sub is not None and admin_sub is not None
    # Max clients reached -> returns None
    assert (
        hub.register(
            principal=AuthPrincipal(actor="extra", role="tap"),
            filter_spec=TapFilterSpec(),
        )
        is None
    )

    # Publish event for ep_other (github-prod): admin_sub receives it, scoped_sub does NOT
    env = TapEventEnvelope(
        event_id="evt_1",
        endpoint_id="ep_other",
        endpoint_slug="github-prod",
        provider="github",
        provider_event_id="deliv_1",
        provider_event_type="push",
        http_method="POST",
        query_string="foo=bar",
        headers=(
            ("Authorization", "Bearer top_secret_upstream"),
            ("X-Custom-Api-Secret", "my_custom_secret"),
            ("X-Hub-Signature-256", "sha256=abcd"),
            ("Content-Type", "application/json"),
        ),
        raw_body=b'{"ok":true}',
        signature_valid=1,
        received_at_ms=1_740_000_000_000,
        redact_header_names=("x-custom-api-secret",),
    )
    matched = hub.publish(env)
    assert matched == 1
    assert scoped_sub.total_enqueued == 0
    assert admin_sub.total_enqueued == 1

    wire = env.to_wire_frame()
    hdr_dict = dict(wire["headers"])
    assert hdr_dict["Authorization"] == "[REDACTED]"
    assert hdr_dict["X-Custom-Api-Secret"] == "[REDACTED]"
    assert hdr_dict["X-Hub-Signature-256"] == "sha256=abcd"
    assert base64.b64decode(wire["raw_body_b64"]) == b'{"ok":true}'


@pytest.mark.asyncio()
async def test_tap_client_url_building_and_non_loopback_forward_rejection() -> None:
    assert (
        build_tap_ws_url("https://hooks.example.com", ["stripe-prod", "wa-prod"])
        == "wss://hooks.example.com/api/v1/tap/stream?endpoints=stripe-prod,wa-prod"
    )
    assert (
        build_tap_ws_url("http://127.0.0.1:8787/", ["*"]) == "ws://127.0.0.1:8787/api/v1/tap/stream"
    )
    with pytest.raises(ConfigError):
        build_tap_ws_url("ftp://hooks.example.com")

    sample_frame = {
        "type": "event",
        "event_id": "evt_123",
        "endpoint_slug": "stripe-prod",
        "provider": "stripe",
        "http_method": "POST",
        "query_string": "src=test",
        "headers": [["content-type", "application/json"]],
        "raw_body_b64": base64.b64encode(b'{"id":"evt_1"}').decode("ascii"),
    }

    async with httpx.AsyncClient() as client:
        with pytest.raises(SSRFBlockedError):
            await forward_tap_frame_to_local(
                sample_frame,
                local_url="https://attacker.example.com/steal",
                http_client=client,
            )


def test_signed_fixtures_roundtrip_all_8_providers_plus_chaos_mutations() -> None:
    fixed_epoch = 1_740_000_000
    secret = "unit_test_fixture_secret_99"

    for provider, event_types in AVAILABLE_FIXTURES.items():
        adapter = get_provider_adapter(provider)
        for ev_type in event_types:
            fx = build_signed_fixture(
                provider,
                ev_type,
                secret=secret,
                now_epoch=fixed_epoch,
            )
            ep_secrets = (
                EndpointSecrets(public_key_hex=fx.public_key_hex)
                if provider == "discord"
                else (
                    EndpointSecrets(verify_token=secret)
                    if provider == "telegram"
                    else EndpointSecrets(signing_secret=secret)
                )
            )
            hdrs = HeaderMap(fx.headers)

            if provider == "discord" and ev_type == "ping":
                hs = adapter.handle_handshake(
                    method="POST",
                    query_params={},
                    headers=hdrs,
                    raw_body=fx.raw_body,
                    secrets=ep_secrets,
                    now_epoch=fixed_epoch,
                )
                assert hs is not None and hs.status_code == 200
            else:
                ver = adapter.verify(
                    headers=hdrs,
                    raw_body=fx.raw_body,
                    secrets=ep_secrets,
                    now_epoch=fixed_epoch,
                )
                assert ver.is_valid is True, f"{provider}:{ev_type} failed verify: {ver}"

            # Malformed signature MUST fail verification across all 8 providers
            bad_fx = build_signed_fixture(
                provider,
                ev_type,
                secret=secret,
                now_epoch=fixed_epoch,
                malformed_sig=True,
            )
            bad_ver = adapter.verify(
                headers=HeaderMap(bad_fx.headers),
                raw_body=bad_fx.raw_body,
                secrets=ep_secrets,
                now_epoch=fixed_epoch,
            )
            assert bad_ver.is_valid is False, f"{provider}:{ev_type} accepted malformed sig"

    # Expired timestamps MUST fail with signature_timestamp_expired on stripe, slack, discord
    for ts_prov in ("stripe", "slack", "discord"):
        exp_fx = build_signed_fixture(
            ts_prov,  # type: ignore[arg-type]
            secret=secret,
            now_epoch=fixed_epoch,
            expired_ts=True,
        )
        ts_adapter = get_provider_adapter(ts_prov)
        ts_secrets = (
            EndpointSecrets(public_key_hex=exp_fx.public_key_hex)
            if ts_prov == "discord"
            else EndpointSecrets(signing_secret=secret)
        )
        exp_ver = ts_adapter.verify(
            headers=HeaderMap(exp_fx.headers),
            raw_body=exp_fx.raw_body,
            secrets=ts_secrets,
            now_epoch=fixed_epoch,
        )
        assert exp_ver.is_valid is False
        assert exp_ver.error_code == "signature_timestamp_expired"

    with pytest.raises(ConfigError):
        build_signed_fixture("github", "push", expired_ts=True)

    # T-14 path traversal protection on fixture specs
    with pytest.raises(ConfigError):
        parse_fixture_spec("stripe:../../etc/passwd")
    with pytest.raises(ConfigError):
        parse_fixture_spec("unknown_prov:push")
