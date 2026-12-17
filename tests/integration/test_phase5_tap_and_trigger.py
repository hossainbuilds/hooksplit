"""Live TCP WebSocket tap, CSWSH security (T-20), read-only isolation (INV-05), and CLI tests."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from websockets.asyncio.client import connect as ws_connect
from websockets.exceptions import ConnectionClosed

from hooksplit.app import create_app
from hooksplit.cli.main import main as cli_main
from hooksplit.config import AppConfig
from hooksplit.crypto import generate_api_token, generate_secret_key
from hooksplit.network import PrivateTargetPolicy, SafeDeliveryClient
from hooksplit.providers import build_signed_fixture, send_signed_fixture
from hooksplit.tap import (
    WS_CLOSE_AUTH_REQUIRED,
    WS_CLOSE_FORBIDDEN,
    WS_CLOSE_TOO_MANY_CLIENTS,
    TapFilterSpec,
    TapHub,
    run_tap_session,
)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@asynccontextmanager
async def _live_uvicorn(app: Starlette) -> AsyncIterator[int]:
    port = _find_free_port()
    uv_cfg = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="error",
        ws="websockets-sansio",
    )
    server = uvicorn.Server(uv_cfg)
    task = asyncio.create_task(server.serve())
    try:
        for _ in range(80):
            if server.started:
                break
            await asyncio.sleep(0.05)
        assert server.started, "Uvicorn test server failed to start"
        yield port
    finally:
        server.should_exit = True
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(task, timeout=5.0)


@pytest.mark.asyncio()
async def test_phase5_cswsh_rbac_security_and_live_split_isolation(tmp_path: Path) -> None:
    admin_tok = generate_api_token().raw_token
    cfg = AppConfig(
        host="127.0.0.1",
        port=8787,
        db_path=tmp_path / "phase5_live.db",
        secret_key=generate_secret_key(),
        admin_token=admin_tok,
        sqlite_synchronous="NORMAL",
    )

    prod_received: list[bytes] = []

    def _prod_handler(req: httpx.Request) -> httpx.Response:
        prod_received.append(req.content)
        return httpx.Response(200, json={"prod_ok": True})

    delivery_client = SafeDeliveryClient(
        policy=PrivateTargetPolicy(),
        transport_override=httpx.MockTransport(_prod_handler),
    )
    tap_hub = TapHub(max_clients=2, max_queue_size=32)
    gateway_app = create_app(
        cfg,
        delivery_client=delivery_client,
        tap_hub=tap_hub,
        start_background_workers=True,
    )

    # Local developer server that intentionally returns HTTP 500 on first event, 200 on second!
    local_captured: list[dict[str, Any]] = []

    async def _local_dev_webhook(request: Request) -> JSONResponse:
        raw = await request.body()
        local_captured.append(
            {
                "headers": dict(request.headers),
                "raw_body": raw,
                "query": str(request.url.query),
            }
        )
        if len(local_captured) == 1:
            return JSONResponse({"local_err": "simulated dev crash"}, status_code=500)
        return JSONResponse({"local_ok": True}, status_code=200)

    local_dev_app = Starlette(routes=[Route("/webhook", _local_dev_webhook, methods=["POST"])])

    try:
        async with (
            _live_uvicorn(gateway_app) as gw_port,
            _live_uvicorn(local_dev_app) as local_port,
            httpx.AsyncClient(base_url=f"http://127.0.0.1:{gw_port}") as api,
        ):
            admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

            # Create two endpoints: stripe-live and github-live
            ep_stripe = (
                await api.post(
                    "/api/v1/endpoints",
                    headers=admin_hdr,
                    json={
                        "slug": "stripe-live",
                        "name": "Stripe Live",
                        "provider": "stripe",
                        "target_url": "https://prod.example.com/webhooks/stripe",
                        "secrets": {"signing_secret": "whsec_phase5_live"},
                    },
                )
            ).json()
            assert "id" in ep_stripe

            ep_github = (
                await api.post(
                    "/api/v1/endpoints",
                    headers=admin_hdr,
                    json={
                        "slug": "github-live",
                        "name": "GitHub Live",
                        "provider": "github",
                        "target_url": "https://prod.example.com/webhooks/github",
                        "secrets": {"signing_secret": "ghsec_phase5_live"},
                    },
                )
            ).json()
            assert "id" in ep_github

            # Issue scoped tap token (only stripe-live) and metrics token (disallowed on tap)
            scoped_tap_tok = (
                await api.post(
                    "/api/v1/tokens",
                    headers=admin_hdr,
                    json={
                        "name": "laptop-stripe-only",
                        "role": "tap",
                        "scoped_endpoint_ids": [ep_stripe["id"]],
                    },
                )
            ).json()["token"]
            metrics_tok = (
                await api.post(
                    "/api/v1/tokens",
                    headers=admin_hdr,
                    json={"name": "prom-scraper", "role": "metrics"},
                )
            ).json()["token"]

            ws_base = f"ws://127.0.0.1:{gw_port}/api/v1/tap/stream"

            # --- Security Check 1 (T-20 CSWSH): Ambient Cookie without Bearer header -> 4401 ---
            async with ws_connect(
                ws_base,
                additional_headers={"Cookie": "hooksplit_session=fake_ambient_browser_cookie"},
            ) as ws_cookie:
                with pytest.raises(ConnectionClosed) as exc_cookie:
                    await ws_cookie.recv()
                assert exc_cookie.value.rcvd is not None
                assert exc_cookie.value.rcvd.code == WS_CLOSE_AUTH_REQUIRED

            # --- Security Check 2 (T-20): Query-string token forbidden -> 4401 ---
            async with ws_connect(f"{ws_base}?token={admin_tok}") as ws_qtok:
                with pytest.raises(ConnectionClosed) as exc_qtok:
                    await ws_qtok.recv()
                assert exc_qtok.value.rcvd is not None
                assert exc_qtok.value.rcvd.code == WS_CLOSE_AUTH_REQUIRED

            # --- Security Check 3 (RBAC): metrics token rejected -> 4403 ---
            async with ws_connect(
                ws_base,
                additional_headers={"Authorization": f"Bearer {metrics_tok}"},
            ) as ws_role:
                with pytest.raises(ConnectionClosed) as exc_role:
                    await ws_role.recv()
                assert exc_role.value.rcvd is not None
                assert exc_role.value.rcvd.code == WS_CLOSE_FORBIDDEN

            # --- Security Check 4 (Scope): out-of-scope or unknown slug returns 4403 ---
            for forbidden_slug in ("github-live", "nonexistent-secret-slug"):
                async with ws_connect(
                    f"{ws_base}?endpoints={forbidden_slug}",
                    additional_headers={"Authorization": f"Bearer {scoped_tap_tok}"},
                ) as ws_scope:
                    with pytest.raises(ConnectionClosed) as exc_scope:
                        await ws_scope.recv()
                    assert exc_scope.value.rcvd is not None
                    assert exc_scope.value.rcvd.code == WS_CLOSE_FORBIDDEN

            # --- Security Check 5 (INV-12): Concurrent client cap (max_clients=2) -> 4429 ---
            hdr_valid = {"Authorization": f"Bearer {scoped_tap_tok}"}
            async with (
                ws_connect(f"{ws_base}?endpoints=stripe-live", additional_headers=hdr_valid) as c1,
                ws_connect(f"{ws_base}?endpoints=stripe-live", additional_headers=hdr_valid) as c2,
            ):
                assert json.loads(await c1.recv())["type"] == "ready"
                assert json.loads(await c2.recv())["type"] == "ready"
                async with ws_connect(
                    f"{ws_base}?endpoints=stripe-live", additional_headers=hdr_valid
                ) as c3:
                    with pytest.raises(ConnectionClosed) as exc_cap:
                        await c3.recv()
                    assert exc_cap.value.rcvd is not None
                    assert exc_cap.value.rcvd.code == WS_CLOSE_TOO_MANY_CLIENTS

            # --- Live End-to-End Split & Read-Only Production Isolation (INV-05) ---
            tap_out = io.StringIO()
            tap_filter = TapFilterSpec.from_wire(
                endpoints=["stripe-live"],
                json_path_equals={"type": "payment_intent.succeeded"},
            )
            tap_task = asyncio.create_task(
                run_tap_session(
                    server_url=f"http://127.0.0.1:{gw_port}",
                    bearer_token=scoped_tap_tok,
                    local_url=f"http://127.0.0.1:{local_port}/webhook",
                    filter_spec=tap_filter,
                    stdout=tap_out,
                    max_events=2,
                )
            )

            for _ in range(50):
                if "Tapping [stripe-live]" in tap_out.getvalue():
                    break
                await asyncio.sleep(0.05)
            assert "Tapping [stripe-live]" in tap_out.getvalue()

            # 1) Send non-matching event (invoice.payment_failed): hits production, skipped by tap
            non_matching = build_signed_fixture(
                "stripe",
                "invoice.payment_failed",
                secret="whsec_phase5_live",
            )
            nm_res = await send_signed_fixture(
                non_matching,
                target_url=f"http://127.0.0.1:{gw_port}/in/stripe-live",
            )
            assert nm_res[0].status_code == 200

            # 2) Send matching event with --duplicate (2 identical deliveries)
            matching_fx = build_signed_fixture(
                "stripe",
                "payment_intent.succeeded",
                secret="whsec_phase5_live",
                overrides={"data.object.amount": "12500"},
            )
            dup_res = await send_signed_fixture(
                matching_fx,
                target_url=f"http://127.0.0.1:{gw_port}/in/stripe-live?mirror=1",
                duplicate=True,
            )
            assert [r.status_code for r in dup_res] == [200, 200]

            tap_results = await asyncio.wait_for(tap_task, timeout=5.0)
            assert len(tap_results) == 2
            # Local dev returned 500 on first event and 200 on second!
            assert tap_results[0].local_status == 500
            assert tap_results[1].local_status == 200

            # Verify localhost received exact raw bytes + X-HookSplit-Tap: true
            assert len(local_captured) == 2
            assert local_captured[0]["raw_body"] == matching_fx.raw_body
            assert local_captured[0]["headers"]["x-hooksplit-tap"] == "true"
            assert local_captured[0]["query"] == "mirror=1"

            # Wait briefly for async production delivery worker to drain all 3 ingested events
            for _ in range(50):
                if len(prod_received) >= 3:
                    break
                await asyncio.sleep(0.05)
            assert len(prod_received) == 3

            # INV-05 verification: All 3 events in SQLite MUST be 'delivered' despite localhost 500!
            ev_list = (await api.get("/api/v1/events", headers=admin_hdr)).json()["events"]
            assert len(ev_list) == 3
            assert all(ev["status"] == "delivered" for ev in ev_list)
            assert all(ev["attempt_count"] == 1 for ev in ev_list)

            # --- CLI 'hooksplit trigger' & 'hooksplit tap' End-to-End Verification ---
            out_list = io.StringIO()
            assert cli_main(["trigger", "--list"], stdout=out_list) == 0
            assert "stripe" in out_list.getvalue() and "discord" in out_list.getvalue()

            out_pk = io.StringIO()
            assert (
                cli_main(
                    ["trigger", "--print-public-key", "--secret", "my_discord_seed"],
                    stdout=out_pk,
                )
                == 0
            )
            assert len(out_pk.getvalue().strip()) == 64

            # CLI trigger with --malformed-sig receives HTTP 401
            out_bad = io.StringIO()
            bad_rc = await asyncio.to_thread(
                cli_main,
                [
                    "trigger",
                    "github:push",
                    "--to",
                    f"http://127.0.0.1:{gw_port}/in/github-live",
                    "--secret",
                    "ghsec_phase5_live",
                    "--malformed-sig",
                ],
                stdout=out_bad,
            )
            assert bad_rc == 0
            assert "HTTP 401" in out_bad.getvalue()

            # CLI tap (--max-events 1) + CLI trigger valid github:push in parallel
            cli_tap_out = io.StringIO()
            with patch.dict(os.environ, {"HOOKSPLIT_TOKEN": admin_tok}, clear=False):
                cli_tap_task = asyncio.create_task(
                    asyncio.to_thread(
                        cli_main,
                        [
                            "tap",
                            "github-live",
                            "--server",
                            f"http://127.0.0.1:{gw_port}",
                            "--to",
                            f"http://127.0.0.1:{local_port}/webhook",
                            "--header",
                            "X-GitHub-Event=push",
                            "--max-events",
                            "1",
                        ],
                        stdout=cli_tap_out,
                    )
                )
                for _ in range(50):
                    if "Tapping [github-live]" in cli_tap_out.getvalue():
                        break
                    await asyncio.sleep(0.05)
                assert "Tapping [github-live]" in cli_tap_out.getvalue()

                out_trig_ok = io.StringIO()
                trig_rc = await asyncio.to_thread(
                    cli_main,
                    [
                        "trigger",
                        "github:push",
                        "--to",
                        f"http://127.0.0.1:{gw_port}/in/github-live",
                        "--secret",
                        "ghsec_phase5_live",
                    ],
                    stdout=out_trig_ok,
                )
                assert trig_rc == 0
                assert "HTTP 200" in out_trig_ok.getvalue()

                tap_rc = await asyncio.wait_for(cli_tap_task, timeout=5.0)
                assert tap_rc == 0
                assert "github-live (github) -> 200" in cli_tap_out.getvalue()
    finally:
        await delivery_client.aclose()
