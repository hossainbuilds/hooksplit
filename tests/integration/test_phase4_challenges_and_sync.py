"""End-to-end Phase 4 ASGI tests: WhatsApp/Slack/Shopify/Discord challenges, sync & auto-defer."""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.applications import Starlette

from hooksplit.app import create_app
from hooksplit.cli.main import main as cli_main
from hooksplit.config import AppConfig
from hooksplit.crypto import generate_api_token, generate_secret_key
from hooksplit.network import PrivateTargetPolicy, SafeDeliveryClient


@asynccontextmanager
async def _asgi_client(app: Starlette) -> AsyncIterator[httpx.AsyncClient]:
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client


@pytest.mark.asyncio()
async def test_phase4_providers_sync_passthrough_and_discord_auto_defer(
    tmp_path: Path,
) -> None:
    fixed_ts = 1_740_000_000
    admin_tok = generate_api_token().raw_token
    cfg = AppConfig(
        host="127.0.0.1",
        port=8787,
        db_path=tmp_path / "phase4.db",
        secret_key=generate_secret_key(),
        admin_token=admin_tok,
        sqlite_synchronous="NORMAL",
    )

    downstream_mode = ["ok"]
    downstream_calls: list[httpx.Request] = []

    def _downstream_handler(req: httpx.Request) -> httpx.Response:
        downstream_calls.append(req)
        mode = downstream_mode[0]
        if mode == "timeout":
            raise httpx.ReadTimeout("Discord bot exceeded 2.5s deadline")
        if mode == "error500":
            return httpx.Response(500, json={"error": "bot crash"})
        if mode == "autocomplete":
            return httpx.Response(
                200,
                json={"type": 8, "data": {"choices": [{"name": "bangla", "value": "bn"}]}},
            )
        return httpx.Response(
            200,
            json={"type": 4, "data": {"content": "Order confirmed!"}},
        )

    delivery_client = SafeDeliveryClient(
        policy=PrivateTargetPolicy(),
        transport_override=httpx.MockTransport(_downstream_handler),
    )

    app = create_app(
        cfg,
        delivery_client=delivery_client,
        start_background_workers=False,
        clock_epoch=lambda: fixed_ts,
        clock_ms=lambda: fixed_ts * 1000,
    )
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

    priv_key = Ed25519PrivateKey.generate()
    pub_hex = priv_key.public_key().public_bytes_raw().hex()

    def _discord_headers(body: bytes) -> dict[str, str]:
        sig = priv_key.sign(f"{fixed_ts}".encode("ascii") + body).hex()
        return {
            "Content-Type": "application/json",
            "X-Signature-Ed25519": sig,
            "X-Signature-Timestamp": str(fixed_ts),
        }

    try:
        async with _asgi_client(app) as client:
            worker = app.state.container.delivery_worker

            # 1. WhatsApp endpoint: GET hub.challenge + POST signed event
            assert (
                await client.post(
                    "/api/v1/endpoints",
                    headers=admin_hdr,
                    json={
                        "slug": "wa-cloud",
                        "name": "WhatsApp Shop Bot",
                        "provider": "whatsapp",
                        "target_url": "https://bot.example.com/whatsapp",
                        "secrets": {
                            "signing_secret": "wa_app_sec",
                            "verify_token": "wa_verify_tok",
                        },
                    },
                )
            ).status_code == 201

            wa_get = await client.get(
                "/in/wa-cloud?hub.mode=subscribe&hub.verify_token=wa_verify_tok&hub.challenge=998877"
            )
            assert wa_get.status_code == 200
            assert wa_get.text == "998877"
            assert wa_get.headers["x-content-type-options"] == "nosniff"
            assert wa_get.headers["content-security-policy"] == "default-src 'none'"

            assert (
                await client.get(
                    "/in/wa-cloud?hub.mode=subscribe&hub.verify_token=wrong&hub.challenge=998877"
                )
            ).status_code == 403

            wa_payload = (
                b'{"entry":[{"changes":[{"field":"messages",'
                b'"value":{"messages":[{"id":"wamid.1","type":"text"}]}}]}]}'
            )
            wa_sig = "sha256=" + hmac.new(b"wa_app_sec", wa_payload, hashlib.sha256).hexdigest()
            wa_post = await client.post(
                "/in/wa-cloud",
                content=wa_payload,
                headers={"X-Hub-Signature-256": wa_sig},
            )
            assert wa_post.status_code == 200

            # 2. Shopify endpoint: Base64 HMAC-SHA256
            assert (
                await client.post(
                    "/api/v1/endpoints",
                    headers=admin_hdr,
                    json={
                        "slug": "shopify-store",
                        "name": "Shopify Store",
                        "provider": "shopify",
                        "target_url": "https://bot.example.com/shopify",
                        "secrets": {"signing_secret": "shop_sec"},
                    },
                )
            ).status_code == 201
            shop_body = b'{"id":555,"currency":"BDT"}'
            shop_b64 = base64.b64encode(
                hmac.new(b"shop_sec", shop_body, hashlib.sha256).digest()
            ).decode("ascii")
            assert (
                await client.post(
                    "/in/shopify-store",
                    content=shop_body,
                    headers={
                        "X-Shopify-Hmac-Sha256": shop_b64,
                        "X-Shopify-Topic": "orders/create",
                    },
                )
            ).status_code == 200

            # 3. Slack: signed url_verification handshake (zero events queued!) + event_callback
            assert (
                await client.post(
                    "/api/v1/endpoints",
                    headers=admin_hdr,
                    json={
                        "slug": "slack-bot",
                        "name": "Slack Bot",
                        "provider": "slack",
                        "target_url": "https://bot.example.com/slack",
                        "secrets": {"signing_secret": "slack_sec"},
                    },
                )
            ).status_code == 201
            chal_raw = b'{"type":"url_verification","challenge":"chal_xyz"}'
            chal_sig = (
                "v0="
                + hmac.new(
                    b"slack_sec",
                    f"v0:{fixed_ts}:".encode("ascii") + chal_raw,
                    hashlib.sha256,
                ).hexdigest()
            )
            # Unsigned challenge rejected with 401
            assert (await client.post("/in/slack-bot", content=chal_raw)).status_code == 401
            # Signed challenge answered inline with 200 {"challenge": "chal_xyz"}
            slack_hs = await client.post(
                "/in/slack-bot",
                content=chal_raw,
                headers={
                    "X-Slack-Request-Timestamp": str(fixed_ts),
                    "X-Slack-Signature": chal_sig,
                },
            )
            assert slack_hs.status_code == 200
            assert slack_hs.json() == {"challenge": "chal_xyz"}

            # 4. Discord defaults to sync_passthrough (timeout_ms=2500) when delivery_mode omitted
            ep_disc_sync = await client.post(
                "/api/v1/endpoints",
                headers=admin_hdr,
                json={
                    "slug": "discord-sync",
                    "name": "Discord Sync Bot",
                    "provider": "discord",
                    "target_url": "https://bot.example.com/discord/interactions",
                    "secrets": {"public_key_hex": pub_hex},
                },
            )
            assert ep_disc_sync.status_code == 201
            assert ep_disc_sync.json()["delivery_mode"] == "sync_passthrough"
            assert ep_disc_sync.json()["timeout_ms"] == 2500

            # Negative PING probe -> 401; valid PING -> 200 {"type":1} even if downstream is down!
            ping_raw = b'{"id":"p1","type":1}'
            downstream_mode[0] = "timeout"
            assert (
                await client.post(
                    "/in/discord-sync",
                    content=ping_raw,
                    headers={
                        "X-Signature-Ed25519": "00" * 64,
                        "X-Signature-Timestamp": str(fixed_ts),
                    },
                )
            ).status_code == 401
            ping_ok = await client.post(
                "/in/discord-sync",
                content=ping_raw,
                headers=_discord_headers(ping_raw),
            )
            assert ping_ok.status_code == 200
            assert ping_ok.json() == {"type": 1}

            # Valid Slash Command (type 2) synchronous relay -> returns downstream JSON directly!
            downstream_mode[0] = "ok"
            cmd_raw = b'{"id":"cmd_1","type":2,"data":{"name":"order"}}'
            sync_resp = await client.post(
                "/in/discord-sync",
                content=cmd_raw,
                headers=_discord_headers(cmd_raw),
            )
            assert sync_resp.status_code == 200
            assert sync_resp.json() == {"type": 4, "data": {"content": "Order confirmed!"}}
            sync_ev_id = sync_resp.headers["x-hooksplit-event-id"]
            sync_ev = (await client.get(f"/api/v1/events/{sync_ev_id}", headers=admin_hdr)).json()
            assert sync_ev["status"] == "delivered"
            assert sync_ev["delivery_attempts"][0]["attempt_kind"] == "sync_passthrough"

            # Downstream timeout on sync_passthrough -> 504 Gateway Timeout & status='failed_sync'
            downstream_mode[0] = "timeout"
            cmd_timeout_raw = b'{"id":"cmd_2","type":2,"data":{"name":"slow"}}'
            to_resp = await client.post(
                "/in/discord-sync",
                content=cmd_timeout_raw,
                headers=_discord_headers(cmd_timeout_raw),
            )
            assert to_resp.status_code == 504
            to_ev_id = to_resp.headers["x-hooksplit-event-id"]
            to_ev = (await client.get(f"/api/v1/events/{to_ev_id}", headers=admin_hdr)).json()
            assert to_ev["status"] == "failed_sync"

            # 5. Discord discord_auto_defer mode: instant {"type":5} + async worker delivery,
            # while type 4 autocomplete still relays synchronously!
            assert (
                await client.post(
                    "/api/v1/endpoints",
                    headers=admin_hdr,
                    json={
                        "slug": "discord-defer",
                        "name": "Discord LLM Agent",
                        "provider": "discord",
                        "delivery_mode": "discord_auto_defer",
                        "target_url": "https://bot.example.com/discord/agent",
                        "secrets": {"public_key_hex": pub_hex},
                    },
                )
            ).status_code == 201

            downstream_mode[0] = "ok"
            calls_before = len(downstream_calls)
            defer_cmd = b'{"id":"cmd_llm","type":2,"token":"inter_tok","data":{"name":"ask"}}'
            defer_resp = await client.post(
                "/in/discord-defer",
                content=defer_cmd,
                headers=_discord_headers(defer_cmd),
            )
            assert defer_resp.status_code == 200
            assert defer_resp.json() == {"type": 5}
            defer_ev_id = defer_resp.headers["x-hooksplit-event-id"]
            # Not yet delivered until async worker runs!
            assert len(downstream_calls) == calls_before
            assert (await client.get(f"/api/v1/events/{defer_ev_id}", headers=admin_hdr)).json()[
                "status"
            ] == "queued"

            # Drain async queue (wa-cloud, shopify-store, and discord-defer = 3 queued events)
            assert await worker.run_once() == 3
            assert (await client.get(f"/api/v1/events/{defer_ev_id}", headers=admin_hdr)).json()[
                "status"
            ] == "delivered"

            # Autocomplete (type 4) on discord_auto_defer relays synchronously!
            downstream_mode[0] = "autocomplete"
            ac_raw = b'{"id":"ac_1","type":4,"data":{"name":"ask"}}'
            ac_resp = await client.post(
                "/in/discord-defer",
                content=ac_raw,
                headers=_discord_headers(ac_raw),
            )
            assert ac_resp.status_code == 200
            assert ac_resp.json()["type"] == 8
    finally:
        await delivery_client.aclose()


@pytest.mark.asyncio()
async def test_phase4_sync_circuit_breaker_concurrency_and_orphan_recovery(
    tmp_path: Path,
) -> None:
    now_box = [1_740_000_000_000]
    admin_tok = generate_api_token().raw_token
    cfg = AppConfig(
        host="127.0.0.1",
        port=8787,
        db_path=tmp_path / "phase4_resilience.db",
        secret_key=generate_secret_key(),
        admin_token=admin_tok,
        sqlite_synchronous="NORMAL",
    )

    downstream_ok = [False]

    def _handler(_req: httpx.Request) -> httpx.Response:
        if downstream_ok[0]:
            return httpx.Response(200, json={"type": 4, "data": {"content": "Recovered"}})
        return httpx.Response(502, json={"error": "upstream down"})

    delivery_client = SafeDeliveryClient(
        policy=PrivateTargetPolicy(),
        transport_override=httpx.MockTransport(_handler),
    )
    app = create_app(
        cfg,
        delivery_client=delivery_client,
        start_background_workers=False,
        clock_epoch=lambda: now_box[0] // 1000,
        clock_ms=lambda: now_box[0],
    )
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    priv_key = Ed25519PrivateKey.generate()
    pub_hex = priv_key.public_key().public_bytes_raw().hex()

    def _headers(body: bytes) -> dict[str, str]:
        ts = now_box[0] // 1000
        sig = priv_key.sign(f"{ts}".encode("ascii") + body).hex()
        return {
            "Content-Type": "application/json",
            "X-Signature-Ed25519": sig,
            "X-Signature-Timestamp": str(ts),
        }

    try:
        async with _asgi_client(app) as client:
            container = app.state.container
            assert (
                await client.post(
                    "/api/v1/endpoints",
                    headers=admin_hdr,
                    json={
                        "slug": "discord-cb",
                        "name": "Discord Circuit Bot",
                        "provider": "discord",
                        "target_url": "https://bot.example.com/discord/cb",
                        "timeout_ms": 500,
                        "concurrency_limit": 1,
                        "secrets": {"public_key_hex": pub_hex},
                    },
                )
            ).status_code == 201

            # Trip circuit breaker (default threshold = 10 consecutive 5xx/timeout failures)
            for idx in range(10):
                body = f'{{"id":"cb_{idx}","type":2,"data":{{"name":"ping"}}}}'.encode()
                r = await client.post("/in/discord-cb", content=body, headers=_headers(body))
                assert r.status_code == 502

            ep_state = (await client.get("/api/v1/endpoints/discord-cb", headers=admin_hdr)).json()
            assert ep_state["circuit_state"] == "open"

            # While open, sync delivery fast-fails with 502 without hitting downstream
            fast_body = b'{"id":"cb_fast","type":2,"data":{"name":"fast"}}'
            fast_resp = await client.post(
                "/in/discord-cb", content=fast_body, headers=_headers(fast_body)
            )
            assert fast_resp.status_code == 502
            assert "circuit breaker is open" in fast_resp.json()["error"]["message"].lower()

            # Advance clock past 60s circuit cooldown -> half_open probe succeeds and closes circuit
            now_box[0] += 61_000
            downstream_ok[0] = True
            probe_body = b'{"id":"cb_probe","type":2,"data":{"name":"probe"}}'
            probe_resp = await client.post(
                "/in/discord-cb", content=probe_body, headers=_headers(probe_body)
            )
            assert probe_resp.status_code == 200
            ep_closed = (await client.get("/api/v1/endpoints/discord-cb", headers=admin_hdr)).json()
            assert ep_closed["circuit_state"] == "closed"

            # Saturate concurrency semaphore (limit=1) -> sync call returns 504 timeout
            ep_rec = container.endpoint_repo.get_by_slug("discord-cb")
            sem = container.delivery_worker._get_semaphore(ep_rec.id, 1)
            await sem.acquire()
            try:
                sat_body = b'{"id":"cb_sat","type":2,"data":{"name":"busy"}}'
                sat_resp = await client.post(
                    "/in/discord-cb", content=sat_body, headers=_headers(sat_body)
                )
                assert sat_resp.status_code == 504
                assert "concurrency limit saturated" in sat_resp.json()["error"]["message"].lower()
            finally:
                sem.release()

            # Simulate crashed delivering_sync orphan; recover_stale_leases marks it failed_sync
            from hooksplit.storage import EventCreateInput

            orphan = container.event_repo.create(
                EventCreateInput(
                    endpoint_id=ep_rec.id,
                    provider="discord",
                    provider_event_id="orphan_1",
                    provider_event_type="application_command:crash",
                    http_method="POST",
                    query_string="",
                    headers=(("content-type", "application/json"),),
                    raw_body=b'{"id":"orphan_1","type":2}',
                    signature_valid=1,
                    signature_error=None,
                    status="delivering_sync",
                ),
                now_ms=now_box[0],
            )
            now_box[0] += 65_000
            recovered = container.event_repo.recover_stale_leases(now_ms=now_box[0])
            assert recovered == 1
            refreshed = container.event_repo.get_by_id(orphan.id)
            assert refreshed.status == "failed_sync"
    finally:
        await delivery_client.aclose()


def test_phase4_cli_discord_and_whatsapp_endpoint_creation(tmp_path: Path) -> None:
    db_file = tmp_path / "cli_p4.db"
    pub_hex = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()

    out_disc = io.StringIO()
    assert (
        cli_main(
            [
                "endpoint",
                "create",
                "--slug",
                "disc-cli",
                "--provider",
                "discord",
                "--delivery-mode",
                "sync_passthrough",
                "--target",
                "https://bot.example.com/discord",
                "--public-key-hex",
                pub_hex,
                "--db",
                str(db_file),
            ],
            stdout=out_disc,
        )
        == 0
    )
    assert "Created endpoint disc-cli" in out_disc.getvalue()

    with patch.dict(os.environ, {"WA_VERIFY_TOK": "vtok_cli_1"}, clear=False):
        out_wa = io.StringIO()
        assert (
            cli_main(
                [
                    "endpoint",
                    "create",
                    "--slug",
                    "wa-cli",
                    "--provider",
                    "whatsapp",
                    "--target",
                    "https://bot.example.com/wa",
                    "--signing-secret-stdin",
                    "--verify-token-env",
                    "WA_VERIFY_TOK",
                    "--db",
                    str(db_file),
                ],
                stdin=io.StringIO("wa_app_secret_cli\n"),
                stdout=out_wa,
            )
            == 0
        )
        assert "Created endpoint wa-cli" in out_wa.getvalue()
