"""End-to-end Phase 3 integration tests: retries, circuit breaker, DLQ, events API, and replay."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import pytest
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
async def test_delivery_retries_dlq_circuit_breaker_and_guarded_replay(
    tmp_path: Path,
) -> None:
    now_ms = [1_740_000_000_000]
    admin_tok = generate_api_token().raw_token
    cfg = AppConfig(
        host="127.0.0.1",
        port=8787,
        db_path=tmp_path / "phase3.db",
        secret_key=generate_secret_key(),
        admin_token=admin_tok,
        sqlite_synchronous="NORMAL",
    )

    prod_responses: list[httpx.Response] = []
    prod_received: list[httpx.Request] = []
    local_received: list[httpx.Request] = []

    def _prod_handler(req: httpx.Request) -> httpx.Response:
        prod_received.append(req)
        if prod_responses:
            return prod_responses.pop(0)
        return httpx.Response(200, json={"ok": True})

    def _local_handler(req: httpx.Request) -> httpx.Response:
        local_received.append(req)
        return httpx.Response(200, text="local-debug-ok")

    delivery_client = SafeDeliveryClient(
        policy=PrivateTargetPolicy(),
        transport_override=httpx.MockTransport(_prod_handler),
        local_transport_override=httpx.MockTransport(_local_handler),
    )

    app = create_app(
        cfg,
        delivery_client=delivery_client,
        start_background_workers=False,
        failure_threshold=2,
        circuit_cooldown_ms=30_000,
        clock_epoch=lambda: now_ms[0] // 1000,
        clock_ms=lambda: now_ms[0],
    )
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

    try:
        async with _asgi_client(app) as client:
            worker = app.state.container.delivery_worker
            gh_sec = "gh_phase3_secret"
            ds_sec = "downstream_internal_hmac"

            create_ep = await client.post(
                "/api/v1/endpoints",
                headers=admin_hdr,
                json={
                    "slug": "gh-prod",
                    "name": "GitHub Prod",
                    "provider": "github",
                    "target_url": "https://prod.example.com/webhooks/github",
                    "max_attempts": 3,
                    "redact_json_paths": ["sender.token"],
                    "secrets": {
                        "signing_secret": gh_sec,
                        "downstream_signing_secret": ds_sec,
                    },
                },
            )
            assert create_ep.status_code == 201
            ep_id = create_ep.json()["id"]

            def _sign_gh(body: bytes) -> dict[str, str]:
                mac = hmac.new(gh_sec.encode(), body, hashlib.sha256).hexdigest()
                return {
                    "Content-Type": "application/json",
                    "X-Hub-Signature-256": f"sha256={mac}",
                    "X-GitHub-Event": "push",
                    "Authorization": "Bearer should_be_redacted",
                }

            # --- Case 1: Transient 503 -> 429 Retry-After: 4 -> 200 OK ---
            body_1 = b'{"ref":"refs/heads/main","order":"INV-501","sender":{"token":"sec_tok_1"}}'
            r1 = await client.post(
                "/in/gh-prod?branch=main", content=body_1, headers=_sign_gh(body_1)
            )
            assert r1.status_code == 200
            ev1_id = r1.json()["event_id"]

            prod_responses.extend(
                [
                    httpx.Response(503, text="maintenance"),
                    httpx.Response(429, headers={"Retry-After": "4"}, text="rate limited"),
                    httpx.Response(200, text="accepted"),
                ]
            )

            # Attempt 1 -> 503 -> retry_scheduled
            assert await worker.run_once() == 1
            ev1_s1 = (await client.get(f"/api/v1/events/{ev1_id}", headers=admin_hdr)).json()
            assert ev1_s1["status"] == "retry_scheduled"
            assert ev1_s1["attempt_count"] == 1

            # Advance clock past Attempt 1 backoff -> Attempt 2 hits 429 Retry-After: 4 (4000 ms)
            now_ms[0] = ev1_s1["next_attempt_at_ms"]
            assert await worker.run_once() == 1
            ev1_s2 = (await client.get(f"/api/v1/events/{ev1_id}", headers=admin_hdr)).json()
            assert ev1_s2["status"] == "retry_scheduled"
            assert ev1_s2["next_attempt_at_ms"] == now_ms[0] + 4_000

            # Circuit tripped to 'open' after 2 consecutive health failures (threshold=2)
            ep_open = (await client.get("/api/v1/endpoints/gh-prod", headers=admin_hdr)).json()
            assert ep_open["circuit_state"] == "open"

            # Before circuit_open_until_ms expires, worker claims 0 events
            now_ms[0] += 5_000
            assert await worker.run_once() == 0

            # Advance past 30s cooldown -> half_open probe succeeds (200 OK) -> circuit closes!
            now_ms[0] += 30_000
            assert await worker.run_once() == 1
            ev1_done = (await client.get(f"/api/v1/events/{ev1_id}", headers=admin_hdr)).json()
            assert ev1_done["status"] == "delivered"
            assert ev1_done["attempt_count"] == 3
            assert "sec_tok_1" not in ev1_done["payload_preview"]
            assert "[REDACTED]" in ev1_done["payload_preview"]

            ep_closed = (await client.get("/api/v1/endpoints/gh-prod", headers=admin_hdr)).json()
            assert ep_closed["circuit_state"] == "closed"
            assert ep_closed["consecutive_failures"] == 0

            # Verify exact raw_body, query string, and valid downstream HMAC signature sent to prod
            last_req = prod_received[-1]
            assert last_req.content == body_1
            assert last_req.url.query == b"branch=main"
            assert "authorization" not in last_req.headers
            assert last_req.headers["X-HookSplit-Event-Id"] == ev1_id
            expected_ds = hmac.new(
                ds_sec.encode(),
                f"{now_ms[0] // 1000}.".encode() + body_1,
                hashlib.sha256,
            ).hexdigest()
            assert (
                last_req.headers["X-HookSplit-Signature"]
                == f"t={now_ms[0] // 1000},v1={expected_ds}"
            )

            # --- Case 2: Terminal 400 -> Dead-Letter -> MCP Local Replay vs Admin Prod Replay ---
            body_2 = b'{"ref":"refs/heads/bug","order":"INV-502"}'
            r2 = await client.post("/in/gh-prod", content=body_2, headers=_sign_gh(body_2))
            ev2_id = r2.json()["event_id"]

            prod_responses.append(httpx.Response(400, text="schema bug in handler"))
            assert await worker.run_once() == 1

            ev2_dlq = (await client.get(f"/api/v1/events/{ev2_id}", headers=admin_hdr)).json()
            assert ev2_dlq["status"] == "dead_letter"
            assert ev2_dlq["dead_letter_reason"] == "terminal_http_400"

            # Mint mcp_local token
            tok_resp = await client.post(
                "/api/v1/tokens",
                headers=admin_hdr,
                json={"name": "agent", "role": "mcp_local", "scoped_endpoint_ids": [ep_id]},
            )
            mcp_hdr = {"Authorization": f"Bearer {tok_resp.json()['token']}"}

            # mcp_local blocked from /raw (INV-09) while admin gets exact unredacted bytes
            assert (
                await client.get(f"/api/v1/events/{ev1_id}/raw", headers=mcp_hdr)
            ).status_code == 403
            raw_dl = await client.get(f"/api/v1/events/{ev1_id}/raw", headers=admin_hdr)
            assert raw_dl.status_code == 200
            assert raw_dl.content == body_1

            # mcp_local blocked from production replay (INV-06)
            assert (
                await client.post(
                    f"/api/v1/events/{ev2_id}/replay",
                    headers=mcp_hdr,
                    json={"destination": "production", "confirm_production": True},
                )
            ).status_code == 403

            # Non-loopback custom_url rejected on custom_local replay
            assert (
                await client.post(
                    f"/api/v1/events/{ev2_id}/replay",
                    headers=mcp_hdr,
                    json={
                        "destination": "custom_local",
                        "custom_url": "https://attacker.example/steal",
                    },
                )
            ).status_code == 400

            # Valid localhost replay succeeds for mcp_local and leaves status in dead_letter!
            local_rep = await client.post(
                f"/api/v1/events/{ev2_id}/replay",
                headers=mcp_hdr,
                json={
                    "destination": "custom_local",
                    "custom_url": "http://127.0.0.1:8000/webhook",
                },
            )
            assert local_rep.status_code == 200
            assert local_rep.json()["event_status"] == "dead_letter"
            assert local_rep.json()["attempt"]["outcome"] == "success"
            assert local_received[-1].headers["X-HookSplit-Replay"] == "true"

            # Admin prod replay without confirm_production -> 400; with confirm_production -> 200
            assert (
                await client.post(
                    f"/api/v1/events/{ev2_id}/replay",
                    headers=admin_hdr,
                    json={"destination": "production", "confirm_production": False},
                )
            ).status_code == 400

            prod_responses.append(httpx.Response(200, text="fixed in prod"))
            prod_rep = await client.post(
                f"/api/v1/events/{ev2_id}/replay",
                headers=admin_hdr,
                json={"destination": "production", "confirm_production": True},
            )
            assert prod_rep.status_code == 200
            assert prod_rep.json()["event_status"] == "delivered"

            # Events list FTS5 search & cursor pagination
            search_res = await client.get("/api/v1/events?q=INV-502", headers=admin_hdr)
            assert [e["id"] for e in search_res.json()["events"]] == [ev2_id]

            page1 = (await client.get("/api/v1/events?limit=1", headers=admin_hdr)).json()
            assert len(page1["events"]) == 1
            assert page1["next_cursor"] is not None
            page2 = (
                await client.get(
                    f"/api/v1/events?limit=1&cursor={page1['next_cursor']}",
                    headers=admin_hdr,
                )
            ).json()
            assert len(page2["events"]) == 1
            assert page2["events"][0]["id"] != page1["events"][0]["id"]

            # --- Case 3: Batch replay-dlq endpoint ---
            body_3 = b'{"order":"INV-503"}'
            r3 = await client.post("/in/gh-prod", content=body_3, headers=_sign_gh(body_3))
            ev3_id = r3.json()["event_id"]
            prod_responses.append(httpx.Response(422, text="bad"))
            await worker.run_once()
            assert (await client.get(f"/api/v1/events/{ev3_id}", headers=admin_hdr)).json()[
                "status"
            ] == "dead_letter"

            assert (
                await client.post(
                    "/api/v1/endpoints/gh-prod/replay-dlq",
                    headers=admin_hdr,
                    json={"confirm_production": False},
                )
            ).status_code == 400

            batch_ok = await client.post(
                "/api/v1/endpoints/gh-prod/replay-dlq",
                headers=admin_hdr,
                json={"confirm_production": True},
            )
            assert batch_ok.status_code == 200
            assert batch_ok.json()["requeued_count"] == 1
            prod_responses.append(httpx.Response(200, text="recovered"))
            await worker.run_once()
            assert (await client.get(f"/api/v1/events/{ev3_id}", headers=admin_hdr)).json()[
                "status"
            ] == "delivered"

            # --- Case 4: Scoped token pagination ignores newer unscoped endpoint events ---
            await client.post(
                "/api/v1/endpoints",
                headers=admin_hdr,
                json={
                    "slug": "unscoped-gen",
                    "name": "Unscoped",
                    "provider": "generic",
                    "target_url": "https://prod.example.com/gen",
                },
            )
            now_ms[0] += 10_000
            for _ in range(3):
                await client.post("/in/unscoped-gen", content=b'{"noise":true}')

            scoped_list = (await client.get("/api/v1/events?limit=2", headers=mcp_hdr)).json()
            assert len(scoped_list["events"]) == 2
            assert all(item["endpoint_id"] == ep_id for item in scoped_list["events"])

            prune_stats = await app.state.container.retention_worker.run_once()
            assert prune_stats.standard_events_deleted == 0
    finally:
        await delivery_client.aclose()


def test_phase3_cli_events_and_replay_commands(tmp_path: Path) -> None:
    db_file = tmp_path / "cli_p3.db"

    cli_main(
        [
            "endpoint",
            "create",
            "--slug",
            "gen-cli",
            "--provider",
            "generic",
            "--target",
            "http://169.254.169.254/latest/meta-data/",
            "--db",
            str(db_file),
        ],
        stdout=io.StringIO(),
    )

    # Seed one event directly through SQLiteEngine/EventRepository
    from hooksplit.crypto import resolve_or_create_dev_secret_box
    from hooksplit.storage import (
        EndpointRepository,
        EventCreateInput,
        EventRepository,
        SQLiteEngine,
    )

    box = resolve_or_create_dev_secret_box(configured_key=None, db_path=db_file, is_loopback=True)
    with SQLiteEngine(db_file, synchronous="NORMAL") as engine:
        ep = EndpointRepository(engine, box).get_by_slug("gen-cli")
        ev = EventRepository(engine).create(
            EventCreateInput(
                endpoint_id=ep.id,
                provider="generic",
                http_method="POST",
                query_string="",
                headers=(("Content-Type", "application/json"),),
                raw_body=b'{"cli_event": true}',
                signature_valid=-1,
                status="dead_letter",
            )
        )
        ev_id = ev.id

    list_out = io.StringIO()
    assert cli_main(["events", "list", "--db", str(db_file)], stdout=list_out) == 0
    assert ev_id in list_out.getvalue()

    insp_out = io.StringIO()
    assert cli_main(["events", "inspect", ev_id, "--db", str(db_file)], stdout=insp_out) == 0
    insp_doc = json.loads(insp_out.getvalue())
    assert insp_doc["payload_preview"] == '{"cli_event": true}'

    raw_out = io.StringIO()
    assert (
        cli_main(["events", "inspect", ev_id, "--raw", "--db", str(db_file)], stdout=raw_out) == 0
    )
    assert raw_out.getvalue() == '{"cli_event": true}'

    # --to-production without --confirm-production MUST fail closed (INV-06)
    err_out = io.StringIO()
    assert (
        cli_main(
            ["replay", ev_id, "--to-production", "--db", str(db_file)],
            stdout=io.StringIO(),
            stderr=err_out,
        )
        == 2
    )
    assert "--confirm-production" in err_out.getvalue()

    # --to-production WITH --confirm-production against 169.254.169.254 is blocked by SSRF guard!
    ssrf_out = io.StringIO()
    assert (
        cli_main(
            [
                "replay",
                ev_id,
                "--to-production",
                "--confirm-production",
                "--db",
                str(db_file),
            ],
            stdout=ssrf_out,
        )
        == 0
    )
    assert "Replay ssrf_blocked" in ssrf_out.getvalue()
