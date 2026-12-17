"""Regression tests verifying adversarial review fixes R-01 through R-05."""

from __future__ import annotations

import io
from pathlib import Path
from urllib.parse import urlencode

import httpx
import pytest
from starlette.requests import Request

from hooksplit.api.auth import AuthPrincipal, extract_client_ip
from hooksplit.app import create_app
from hooksplit.cli.main import main as cli_main
from hooksplit.config import AppConfig
from hooksplit.crypto import generate_api_token, generate_secret_key
from hooksplit.network import PrivateTargetPolicy, SafeDeliveryClient
from hooksplit.storage import (
    ApiTokenRepository,
    AuditLogRepository,
    EventRepository,
    SQLiteEngine,
)
from hooksplit.tap import TapEventEnvelope, TapFilterSpec, TapHub


@pytest.mark.asyncio()
async def test_r01_telegram_secret_header_restored_only_on_verified_production_delivery(
    tmp_path: Path,
) -> None:
    """R-01: Verified Telegram production deliveries receive X-Telegram-Bot-Api-Secret-Token,
    while SQLite storage, local replays, and unverified events never expose the secret (INV-09).
    """
    admin_tok = generate_api_token().raw_token
    cfg = AppConfig(
        host="127.0.0.1",
        port=8787,
        db_path=tmp_path / "r01_telegram.db",
        secret_key=generate_secret_key(),
        admin_token=admin_tok,
        sqlite_synchronous="NORMAL",
    )

    prod_captured: list[httpx.Request] = []
    local_captured: list[httpx.Request] = []

    def _prod_handler(req: httpx.Request) -> httpx.Response:
        prod_captured.append(req)
        return httpx.Response(200, json={"ok": True})

    def _local_handler(req: httpx.Request) -> httpx.Response:
        local_captured.append(req)
        return httpx.Response(200, json={"local_ok": True})

    delivery_client = SafeDeliveryClient(
        policy=PrivateTargetPolicy(),
        transport_override=httpx.MockTransport(_prod_handler),
        local_transport_override=httpx.MockTransport(_local_handler),
    )
    app = create_app(cfg, delivery_client=delivery_client, start_background_workers=False)

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

                # 1. Verified Telegram endpoint
                assert (
                    await client.post(
                        "/api/v1/endpoints",
                        headers=admin_hdr,
                        json={
                            "slug": "tg-verified",
                            "name": "Telegram Verified Bot",
                            "provider": "telegram",
                            "target_url": "https://bot.example.com/telegram/webhook",
                            "reject_invalid_sig": True,
                            "secrets": {"signing_secret": "tg_prod_secret_999"},
                        },
                    )
                ).status_code == 201

                # 2. Unverified-allowed Telegram endpoint (--allow-unverified)
                assert (
                    await client.post(
                        "/api/v1/endpoints",
                        headers=admin_hdr,
                        json={
                            "slug": "tg-permissive",
                            "name": "Telegram Permissive Bot",
                            "provider": "telegram",
                            "target_url": "https://bot.example.com/telegram/permissive",
                            "reject_invalid_sig": False,
                            "secrets": {"signing_secret": "tg_permissive_secret_888"},
                        },
                    )
                ).status_code == 201

                # 3. Ingest valid Telegram update
                ing_ok = await client.post(
                    "/in/tg-verified",
                    headers={
                        "Content-Type": "application/json",
                        "X-Telegram-Bot-Api-Secret-Token": "tg_prod_secret_999",
                    },
                    content=b'{"update_id":1001,"message":{"text":"hello"}}',
                )
                assert ing_ok.status_code == 200
                verified_event_id = ing_ok.json()["event_id"]

                # Stored event headers MUST stay [REDACTED] (INV-09)
                detail = (
                    await client.get(f"/api/v1/events/{verified_event_id}", headers=admin_hdr)
                ).json()
                stored_hdrs = {k.lower(): v for k, v in detail["headers"]}
                assert stored_hdrs["x-telegram-bot-api-secret-token"] == "[REDACTED]"

                # Production delivery MUST restore X-Telegram-Bot-Api-Secret-Token
                await app.state.container.delivery_worker.run_once()
                assert len(prod_captured) == 1
                assert (
                    prod_captured[0].headers.get("x-telegram-bot-api-secret-token")
                    == "tg_prod_secret_999"
                )

                # Local replay MUST NOT attach production Telegram secret token
                rep_local = await client.post(
                    f"/api/v1/events/{verified_event_id}/replay",
                    headers=admin_hdr,
                    json={
                        "destination": "custom_local",
                        "custom_url": "http://127.0.0.1:9001/telegram-debug",
                    },
                )
                assert rep_local.status_code == 200
                assert len(local_captured) == 1
                assert "x-telegram-bot-api-secret-token" not in local_captured[0].headers

                # 4. Unverified Telegram event on permissive endpoint MUST NOT get secret header
                prod_captured.clear()
                ing_forged = await client.post(
                    "/in/tg-permissive",
                    headers={
                        "Content-Type": "application/json",
                        "X-Telegram-Bot-Api-Secret-Token": "wrong_attacker_token",
                    },
                    content=b'{"update_id":1002,"message":{"text":"forged"}}',
                )
                assert ing_forged.status_code == 200
                await app.state.container.delivery_worker.run_once()
                assert len(prod_captured) == 1
                assert "x-telegram-bot-api-secret-token" not in prod_captured[0].headers
    finally:
        await delivery_client.aclose()


@pytest.mark.asyncio()
async def test_r02_loopback_proxy_client_ip_and_anti_spoofing(tmp_path: Path) -> None:
    """R-02: Loopback reverse proxy resolves rightmost X-Forwarded-For IP (isolating distinct
    remote users and defeating client-prepended spoofing), while direct non-loopback peers
    ignore X-Forwarded-For entirely.
    """
    admin_tok = generate_api_token().raw_token
    cfg = AppConfig(
        host="127.0.0.1",
        port=8787,
        db_path=tmp_path / "r02_proxy_ip.db",
        secret_key=generate_secret_key(),
        admin_token=admin_tok,
        sqlite_synchronous="NORMAL",
    )
    app = create_app(cfg, start_background_workers=False)

    async with app.router.lifespan_context(app):
        # 1. Traffic arriving via local reverse proxy on 127.0.0.1
        loopback_transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 51000))
        async with httpx.AsyncClient(
            transport=loopback_transport, base_url="http://127.0.0.1:8787"
        ) as proxy_client:
            bad_form = urlencode({"credential": "wrong_secret_value", "next": "/ui"}).encode()
            for idx in range(5):
                # Attacker rotates spoofed left XFF entry; local proxy appends real 203.0.113.10
                r = await proxy_client.post(
                    "/ui/login",
                    headers={
                        "Content-Type": "application/x-www-form-urlencoded",
                        "Origin": "http://127.0.0.1:8787",
                        "X-Forwarded-For": f"198.51.100.{idx + 1}, 203.0.113.10",
                    },
                    content=bad_form,
                )
                assert r.status_code == 401

            # 6th attempt from 203.0.113.10 is rate-limited despite spoofed left IP
            throttled = await proxy_client.post(
                "/ui/login",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": "http://127.0.0.1:8787",
                    "X-Forwarded-For": "198.51.100.250, 203.0.113.10",
                },
                content=bad_form,
            )
            assert throttled.status_code == 429

            # Legitimate user from 203.0.113.20 behind the same local reverse proxy is NOT blocked
            good_form = urlencode({"credential": admin_tok, "next": "/ui"}).encode()
            legit = await proxy_client.post(
                "/ui/login",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": "http://127.0.0.1:8787",
                    "X-Forwarded-For": "203.0.113.20",
                },
                content=good_form,
            )
            assert legit.status_code == 303

        # 2. Direct non-loopback peer cannot spoof X-Forwarded-For to evade throttling
        direct_transport = httpx.ASGITransport(app=app, client=("198.51.100.5", 44321))
        async with httpx.AsyncClient(
            transport=direct_transport, base_url="http://127.0.0.1:8787"
        ) as direct_client:
            bad_form = urlencode({"credential": "wrong_secret_value", "next": "/ui"}).encode()
            for idx in range(5):
                r = await direct_client.post(
                    "/ui/login",
                    headers={
                        "Content-Type": "application/x-www-form-urlencoded",
                        "Origin": "http://127.0.0.1:8787",
                        "X-Forwarded-For": f"203.0.113.{100 + idx}",
                    },
                    content=bad_form,
                )
                assert r.status_code == 401

            direct_throttled = await direct_client.post(
                "/ui/login",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": "http://127.0.0.1:8787",
                    "X-Forwarded-For": "203.0.113.222",
                },
                content=bad_form,
            )
            assert direct_throttled.status_code == 429


@pytest.mark.asyncio()
async def test_r03_token_scoping_resolves_slugs_and_rejects_unknown(tmp_path: Path) -> None:
    """R-03: Both POST /api/v1/tokens and local CLI 'hooksplit token create --endpoints'
    resolve endpoint slugs to canonical ep_... IDs and reject unknown slugs with 400 / exit 2.
    """
    admin_tok = generate_api_token().raw_token
    secret_key = generate_secret_key()
    db_path = tmp_path / "r03_tokens.db"
    cfg = AppConfig(
        host="127.0.0.1",
        port=8787,
        db_path=db_path,
        secret_key=secret_key,
        admin_token=admin_tok,
        sqlite_synchronous="NORMAL",
    )
    app = create_app(cfg, start_background_workers=False)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

            ep1 = (
                await client.post(
                    "/api/v1/endpoints",
                    headers=admin_hdr,
                    json={
                        "slug": "stripe-main",
                        "name": "Stripe Main",
                        "provider": "generic",
                        "target_url": "https://prod.example.com/stripe",
                    },
                )
            ).json()
            await client.post(
                "/api/v1/endpoints",
                headers=admin_hdr,
                json={
                    "slug": "github-ci",
                    "name": "GitHub CI",
                    "provider": "generic",
                    "target_url": "https://prod.example.com/github",
                },
            )

            # Mint token via REST API using endpoint SLUG ("stripe-main") instead of ep_... ID
            mint_resp = await client.post(
                "/api/v1/tokens",
                headers=admin_hdr,
                json={
                    "name": "slug-scoped-operator",
                    "role": "operator",
                    "scoped_endpoint_ids": ["stripe-main"],
                },
            )
            assert mint_resp.status_code == 201
            minted = mint_resp.json()
            assert minted["scoped_endpoint_ids"] == [ep1["id"]]

            op_hdr = {"Authorization": f"Bearer {minted['token']}"}
            assert (
                await client.get("/api/v1/events?endpoint_slug=stripe-main", headers=op_hdr)
            ).status_code == 200
            assert (
                await client.get("/api/v1/events?endpoint_slug=github-ci", headers=op_hdr)
            ).status_code == 403

            # Unknown slug or empty list rejected with 400
            bad_slug = await client.post(
                "/api/v1/tokens",
                headers=admin_hdr,
                json={
                    "name": "bad-slug",
                    "role": "tap",
                    "scoped_endpoint_ids": ["nonexistent-slug"],
                },
            )
            assert bad_slug.status_code == 400
            assert bad_slug.json()["error"]["code"] == "invalid_scoped_endpoints"

            empty_scope = await client.post(
                "/api/v1/tokens",
                headers=admin_hdr,
                json={
                    "name": "empty-scope",
                    "role": "tap",
                    "scoped_endpoint_ids": [],
                },
            )
            assert empty_scope.status_code == 400

    # Verify local CLI (--db) also resolves slugs to canonical ep_... IDs & rejects typos
    cli_out = io.StringIO()
    cli_err = io.StringIO()
    rc_ok = cli_main(
        [
            "token",
            "create",
            "--name",
            "cli-slug-tok",
            "--role",
            "tap",
            "--endpoints",
            "stripe-main",
            "--db",
            str(db_path),
        ],
        stdout=cli_out,
        stderr=cli_err,
    )
    assert rc_ok == 0

    with SQLiteEngine(db_path, synchronous="NORMAL") as engine:
        tok_repo = ApiTokenRepository(engine)
        cli_rec = next(t for t in tok_repo.list_all() if t.name == "cli-slug-tok")
        assert cli_rec.scoped_endpoint_ids == (ep1["id"],)

    bad_out = io.StringIO()
    bad_err = io.StringIO()
    rc_bad = cli_main(
        [
            "token",
            "create",
            "--name",
            "cli-typo-tok",
            "--role",
            "tap",
            "--endpoints",
            "typo-missing-slug",
            "--db",
            str(db_path),
        ],
        stdout=bad_out,
        stderr=bad_err,
    )
    assert rc_bad == 2
    assert "Unknown endpoint slug or ID" in bad_err.getvalue()


@pytest.mark.asyncio()
async def test_r04_tap_dropped_frames_prometheus_counter_monotonic_across_disconnect(
    tmp_path: Path,
) -> None:
    """R-04: hooksplit_tap_dropped_frames_total remains monotonically non-decreasing after
    a slow WebSocket tap consumer disconnects.
    """
    admin_tok = generate_api_token().raw_token
    cfg = AppConfig(
        host="127.0.0.1",
        port=8787,
        db_path=tmp_path / "r04_metrics.db",
        secret_key=generate_secret_key(),
        admin_token=admin_tok,
        sqlite_synchronous="NORMAL",
    )
    tap_hub = TapHub(max_clients=4, max_queue_size=2)
    app = create_app(cfg, tap_hub=tap_hub, start_background_workers=False)

    async with app.router.lifespan_context(app):
        sub = tap_hub.register(
            principal=AuthPrincipal(actor="tok_slow", role="tap", scoped_endpoint_ids=None),
            filter_spec=TapFilterSpec(),
        )
        assert sub is not None

        for i in range(5):
            tap_hub.publish(
                TapEventEnvelope(
                    event_id=f"evt_{i}",
                    endpoint_id="ep_1",
                    endpoint_slug="demo-ep",
                    provider="generic",
                    provider_event_id=None,
                    provider_event_type=None,
                    http_method="POST",
                    query_string="",
                    headers=(),
                    raw_body=b"{}",
                    signature_valid=-1,
                    received_at_ms=1_000 + i,
                )
            )

        assert sub.total_dropped == 3
        assert tap_hub.total_dropped_frames == 3

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
            m_before = (await client.get("/metrics", headers=admin_hdr)).text
            assert "hooksplit_tap_active_subscribers 1" in m_before
            assert "hooksplit_tap_dropped_frames_total 3" in m_before

            # Disconnect the slow consumer; counter MUST remain 3
            tap_hub.unregister(sub.subscriber_id)

            m_after = (await client.get("/metrics", headers=admin_hdr)).text
            assert "hooksplit_tap_active_subscribers 0" in m_after
            assert "hooksplit_tap_dropped_frames_total 3" in m_after


def test_r05_audit_logs_bounded_ttl_pruning_and_cli_output(tmp_path: Path) -> None:
    """R-05: EventRepository.prune and 'hooksplit db prune' count and prune expired audit_logs
    in bounded batches while preserving recent audit records (INV-12).
    """
    db_path = tmp_path / "r05_audit_prune.db"
    with SQLiteEngine(db_path, synchronous="NORMAL") as engine:
        engine.migrate()
        aud_repo = AuditLogRepository(engine)
        ev_repo = EventRepository(engine)

        for idx in range(3):
            aud_repo.append(
                actor="admin",
                action="token.create",
                target_type="token",
                target_id=f"tok_old_{idx}",
                now_ms=100_000 + idx,
            )
        for idx in range(2):
            aud_repo.append(
                actor="admin",
                action="endpoint.create",
                target_type="endpoint",
                target_id=f"ep_recent_{idx}",
                now_ms=500_000_000_000 + idx,
            )

        dry = ev_repo.prune(
            standard_cutoff_ms=1_000_000,
            dlq_cutoff_ms=1_000_000,
            audit_cutoff_ms=1_000_000,
            batch_size=2,
            dry_run=True,
        )
        assert dry.dry_run is True
        assert dry.audit_logs_deleted == 3
        assert len(aud_repo.list_recent(limit=10)) == 5

        pruned = ev_repo.prune(
            standard_cutoff_ms=1_000_000,
            dlq_cutoff_ms=1_000_000,
            audit_cutoff_ms=1_000_000,
            batch_size=2,
            dry_run=False,
        )
        assert pruned.dry_run is False
        assert pruned.audit_logs_deleted == 3
        remaining = aud_repo.list_recent(limit=10)
        assert len(remaining) == 2
        assert {r.target_id for r in remaining} == {"ep_recent_0", "ep_recent_1"}

    cli_out = io.StringIO()
    assert cli_main(["db", "prune", "--dry-run", "--db", str(db_path)], stdout=cli_out) == 0
    assert "audit log(s)" in cli_out.getvalue()


def test_r02_extract_client_ip_edge_formats() -> None:
    """Verify IPv6 bracketed, IPv4:port, X-Real-IP, malformed, and missing-client edge cases."""

    def _req(
        client_tuple: tuple[str, int] | None,
        headers: list[tuple[bytes, bytes]],
    ) -> Request:
        return Request(
            {
                "type": "http",
                "method": "GET",
                "path": "/",
                "headers": headers,
                "client": client_tuple,
            }
        )

    assert extract_client_ip(_req(None, [])) == ""
    assert (
        extract_client_ip(_req(("127.0.0.1", 8080), [(b"x-forwarded-for", b"[2001:db8::42]:8443")]))
        == "2001:db8::42"
    )
    assert (
        extract_client_ip(
            _req(("127.0.0.1", 8080), [(b"x-forwarded-for", b"203.0.113.9:54321, garbage, []")])
        )
        == "203.0.113.9"
    )
    assert (
        extract_client_ip(
            _req(
                ("::1", 8080),
                [
                    (b"x-forwarded-for", b"not_an_ip, 999.999.1.1:80"),
                    (b"x-real-ip", b"198.51.100.77"),
                ],
            )
        )
        == "198.51.100.77"
    )
    assert (
        extract_client_ip(_req(("127.0.0.1", 8080), [(b"x-real-ip", b"invalid_host")]))
        == "127.0.0.1"
    )
