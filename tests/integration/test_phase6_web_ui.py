"""End-to-end Phase 6 Web Inspector workflow: CRUD, HTMX FTS5 search, RBAC, and guarded replay."""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import pytest
from starlette.applications import Starlette

from hooksplit.app import create_app
from hooksplit.config import AppConfig
from hooksplit.crypto import generate_api_token, generate_secret_key
from hooksplit.network import PrivateTargetPolicy, SafeDeliveryClient

_CSRF_RE = re.compile(r'name="csrf_token"\s+value="([0-9a-f]{64})"')


@asynccontextmanager
async def _ui_client(app: Starlette) -> AsyncIterator[httpx.AsyncClient]:
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client


def _csrf(text: str) -> str:
    m = _CSRF_RE.search(text)
    assert m is not None
    return m.group(1)


@pytest.mark.asyncio()
async def test_phase6_full_admin_and_scoped_operator_ui_workflow(tmp_path: Path) -> None:
    fixed_ts = 1_740_000_000
    admin_tok = generate_api_token().raw_token
    cfg = AppConfig(
        host="127.0.0.1",
        port=8787,
        db_path=tmp_path / "phase6_ui.db",
        secret_key=generate_secret_key(),
        admin_token=admin_tok,
        sqlite_synchronous="NORMAL",
    )

    prod_healthy = [False]
    local_replays: list[bytes] = []

    def _mock_handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "127.0.0.1":
            local_replays.append(req.content)
            return httpx.Response(200, json={"local_debug": "ok"})
        if prod_healthy[0]:
            return httpx.Response(200, json={"prod": "accepted"})
        return httpx.Response(503, json={"prod": "down"})

    mock_transport = httpx.MockTransport(_mock_handler)
    delivery_client = SafeDeliveryClient(
        policy=PrivateTargetPolicy(),
        transport_override=mock_transport,
        local_transport_override=mock_transport,
    )
    app = create_app(
        cfg,
        delivery_client=delivery_client,
        start_background_workers=False,
        clock_epoch=lambda: fixed_ts,
        clock_ms=lambda: fixed_ts * 1000,
    )

    try:
        async with _ui_client(app) as client:
            # 1. Unauthenticated /ui redirects to /ui/login
            unauth = await client.get("/ui/events")
            assert unauth.status_code == 303
            assert "/ui/login" in unauth.headers["location"]

            # 2. Admin logs in and creates two endpoints via Web UI form
            assert (await client.get("/ui/login")).status_code == 200
            assert (
                await client.post("/ui/login", data={"credential": admin_tok, "next": "/ui"})
            ).status_code == 303

            new_page = await client.get("/ui/endpoints/new")
            assert new_page.status_code == 200
            csrf_tok = _csrf(new_page.text)

            create_stripe = await client.post(
                "/ui/endpoints",
                data={
                    "csrf_token": csrf_tok,
                    "slug": "stripe-ui",
                    "name": "Stripe UI Endpoint",
                    "provider": "stripe",
                    "delivery_mode": "async_queue",
                    "target_url": "https://prod.example.com/stripe",
                    "signing_secret": "whsec_ui_test_1",
                    "reject_invalid_sig": "true",
                },
            )
            assert create_stripe.status_code == 303

            # Set max_attempts=1 on stripe-ui so first failure lands in dead_letter
            await client.patch(
                "/api/v1/endpoints/stripe-ui",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"max_attempts": 1},
            )

            create_other = await client.post(
                "/ui/endpoints",
                data={
                    "csrf_token": csrf_tok,
                    "slug": "generic-other",
                    "name": "Other Team Endpoint",
                    "provider": "generic",
                    "target_url": "https://prod.example.com/other",
                },
            )
            assert create_other.status_code == 303

            # 3. Pause and Resume stripe-ui from /ui overview
            toggle_pause = await client.post(
                "/ui/endpoints/stripe-ui/toggle",
                data={"csrf_token": csrf_tok},
            )
            assert toggle_pause.status_code == 303
            assert "PAUSED" in (await client.get("/ui")).text

            toggle_resume = await client.post(
                "/ui/endpoints/stripe-ui/toggle",
                data={"csrf_token": csrf_tok},
            )
            assert toggle_resume.status_code == 303

            # 4. Ingest signed Stripe event + other endpoint event, run worker -> dead_letter
            stripe_body = b'{"id":"evt_ui_1","type":"invoice.paid","customer":"cus_dhaka_777"}'
            stripe_sig = (
                f"t={fixed_ts},v1="
                + hmac.new(
                    b"whsec_ui_test_1",
                    f"{fixed_ts}.".encode("ascii") + stripe_body,
                    hashlib.sha256,
                ).hexdigest()
            )
            s_ing = await client.post(
                "/in/stripe-ui",
                content=stripe_body,
                headers={"Stripe-Signature": stripe_sig, "Content-Type": "application/json"},
            )
            assert s_ing.status_code == 200
            stripe_ev_id = s_ing.json()["event_id"]

            other_ing = await client.post(
                "/in/generic-other",
                content=b'{"team":"secret_other_team"}',
            )
            assert other_ing.status_code == 200
            other_ev_id = other_ing.json()["event_id"]

            await app.state.container.delivery_worker.run_once()

            # 5. Full HTML + HTMX partial FTS5 search on /ui/events?q=cus_dhaka_777
            full_search = await client.get("/ui/events?q=cus_dhaka_777&status=dead_letter")
            assert full_search.status_code == 200
            assert stripe_ev_id in full_search.text
            assert other_ev_id not in full_search.text

            htmx_partial = await client.get(
                "/ui/events?q=cus_dhaka_777",
                headers={"HX-Request": "true"},
            )
            assert htmx_partial.status_code == 200
            assert "<!DOCTYPE html>" not in htmx_partial.text
            assert stripe_ev_id in htmx_partial.text

            # 6. Raw download + Guarded UI Replay (Localhost, Unconfirmed Prod 400, Confirmed Prod)
            raw_dl = await client.get(f"/ui/events/{stripe_ev_id}/raw")
            assert raw_dl.status_code == 200
            assert raw_dl.content == stripe_body
            assert "attachment" in raw_dl.headers["content-disposition"]

            local_rep = await client.post(
                f"/ui/events/{stripe_ev_id}/replay",
                data={
                    "csrf_token": csrf_tok,
                    "destination": "custom_local",
                    "custom_url": "http://127.0.0.1:9000/local-hook",
                },
            )
            assert local_rep.status_code == 303
            assert local_replays == [stripe_body]
            # Local replay MUST NOT mark production event delivered (INV-05/INV-06)
            assert "dead_letter" in (await client.get(f"/ui/events/{stripe_ev_id}")).text

            # Production replay without confirm_production checkbox -> 400 error
            unconfirmed_prod = await client.post(
                f"/ui/events/{stripe_ev_id}/replay",
                data={"csrf_token": csrf_tok, "destination": "production"},
            )
            assert unconfirmed_prod.status_code == 400
            assert "confirmation" in unconfirmed_prod.text.lower()

            # Batch DLQ replay from overview with confirm_production=true -> requeues and delivers!
            prod_healthy[0] = True
            dlq_batch = await client.post(
                "/ui/endpoints/stripe-ui/replay-dlq",
                data={"csrf_token": csrf_tok, "confirm_production": "true"},
            )
            assert dlq_batch.status_code == 303
            await app.state.container.delivery_worker.run_once()
            assert "delivered" in (await client.get(f"/ui/events/{stripe_ev_id}")).text

            # 7. Scoped operator login: can view stripe-ui, forbidden on generic-other & admin POSTs
            ep_stripe_id = (
                await client.get(
                    "/api/v1/endpoints/stripe-ui",
                    headers={"Authorization": f"Bearer {admin_tok}"},
                )
            ).json()["id"]
            op_created = (
                await client.post(
                    "/api/v1/tokens",
                    headers={"Authorization": f"Bearer {admin_tok}"},
                    json={
                        "name": "stripe-operator-ui",
                        "role": "operator",
                        "scoped_endpoint_ids": [ep_stripe_id],
                    },
                )
            ).json()
            op_tok = op_created["token"]
            op_tok_id = op_created["id"]

            await client.post("/ui/logout", data={"csrf_token": csrf_tok})
            assert (await client.post("/ui/login", data={"credential": op_tok})).status_code == 303

            op_ov = await client.get("/ui")
            assert op_ov.status_code == 200
            assert "stripe-ui" in op_ov.text
            assert "generic-other" not in op_ov.text
            op_csrf = _csrf(op_ov.text)

            assert (await client.get("/ui/endpoints/new")).status_code == 403
            assert (
                await client.post(
                    "/ui/endpoints/stripe-ui/toggle",
                    data={"csrf_token": op_csrf},
                )
            ).status_code == 403
            assert (await client.get(f"/ui/events/{other_ev_id}")).status_code == 403
            assert (await client.get(f"/ui/events/{other_ev_id}/raw")).status_code == 403

            # 8. Revoking backing API token immediately invalidates the active UI session!
            assert (
                await client.delete(
                    f"/api/v1/tokens/{op_tok_id}",
                    headers={"Authorization": f"Bearer {admin_tok}"},
                )
            ).status_code == 200
            revoked_ui = await client.get("/ui")
            assert revoked_ui.status_code == 303
            assert revoked_ui.headers["location"].startswith("/ui/login")
    finally:
        await delivery_client.aclose()
