"""End-to-end Phase 8 tests for /healthz, /readyz, and RBAC Prometheus /metrics."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from hooksplit import __version__
from hooksplit.api import PROMETHEUS_CONTENT_TYPE
from hooksplit.app import create_app
from hooksplit.config import AppConfig
from hooksplit.crypto import generate_api_token, generate_secret_key
from hooksplit.network import PrivateTargetPolicy, SafeDeliveryClient


@pytest.mark.asyncio()
async def test_healthz_readyz_and_rbac_prometheus_metrics(tmp_path: Path) -> None:
    admin_tok = generate_api_token().raw_token
    cfg = AppConfig(
        host="127.0.0.1",
        port=8787,
        db_path=tmp_path / "phase8_obs.db",
        secret_key=generate_secret_key(),
        admin_token=admin_tok,
        sqlite_synchronous="NORMAL",
    )
    delivery_client = SafeDeliveryClient(
        policy=PrivateTargetPolicy(),
        transport_override=httpx.MockTransport(lambda _r: httpx.Response(200, json={"ok": True})),
    )
    app = create_app(cfg, delivery_client=delivery_client, start_background_workers=False)

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

                # 1. /healthz and /readyz return 200 OK unauthenticated
                hz = await client.get("/healthz")
                assert hz.status_code == 200
                assert hz.json()["status"] == "ok"

                rz = await client.get("/readyz")
                assert rz.status_code == 200
                assert rz.json() == {"status": "ready", "sqlite": "ok", "version": __version__}

                # 2. Seed one endpoint + one delivered event
                assert (
                    await client.post(
                        "/api/v1/endpoints",
                        headers=admin_hdr,
                        json={
                            "slug": "obs-ep",
                            "name": "Observability Endpoint",
                            "provider": "generic",
                            "target_url": "https://prod.example.com/obs",
                        },
                    )
                ).status_code == 201
                assert (await client.post("/in/obs-ep", content=b'{"ping":1}')).status_code == 200
                await app.state.container.delivery_worker.run_once()

                # 3. /metrics RBAC: unauthenticated -> 401; tap role -> 403; metrics role -> 200
                assert (await client.get("/metrics")).status_code == 401

                tap_tok = (
                    await client.post(
                        "/api/v1/tokens",
                        headers=admin_hdr,
                        json={"name": "tap-no-metrics", "role": "tap"},
                    )
                ).json()["token"]
                assert (
                    await client.get("/metrics", headers={"Authorization": f"Bearer {tap_tok}"})
                ).status_code == 403

                metrics_tok = (
                    await client.post(
                        "/api/v1/tokens",
                        headers=admin_hdr,
                        json={"name": "prometheus-scraper", "role": "metrics"},
                    )
                ).json()["token"]
                prom_resp = await client.get(
                    "/metrics",
                    headers={"Authorization": f"Bearer {metrics_tok}"},
                )
                assert prom_resp.status_code == 200
                assert prom_resp.headers["content-type"] == PROMETHEUS_CONTENT_TYPE
                prom_body = prom_resp.text

                assert f'hooksplit_build_info{{version="{__version__}"}} 1' in prom_body
                assert "hooksplit_sqlite_size_bytes " in prom_body
                assert (
                    'hooksplit_endpoints_configured{provider="generic",'
                    'delivery_mode="async_queue",circuit_state="closed",enabled="true"} 1'
                    in prom_body
                )
                assert (
                    'hooksplit_events_stored{endpoint_slug="obs-ep",'
                    'provider="generic",status="delivered"} 1' in prom_body
                )
                assert (
                    'hooksplit_delivery_attempts_stored{attempt_kind="scheduled",'
                    'outcome="success"} 1' in prom_body
                )

                # 4. Closing SQLite engine causes /readyz to report 503 not_ready truthfully
                app.state.container.sqlite_engine.close()
                rz_down = await client.get("/readyz")
                assert rz_down.status_code == 503
                assert rz_down.json()["error"]["code"] == "not_ready"
    finally:
        await delivery_client.aclose()
