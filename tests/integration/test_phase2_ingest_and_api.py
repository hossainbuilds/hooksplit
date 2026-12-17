"""ASGI integration and security tests for Phase 2 ingestion, RBAC APIs, and CLI."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import io
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from starlette.applications import Starlette

from hooksplit.app import create_app
from hooksplit.cli.main import main as cli_main
from hooksplit.config import AppConfig
from hooksplit.crypto import generate_api_token, generate_secret_key
from hooksplit.exceptions import StorageError


def _make_test_config(
    tmp_path: Path,
    *,
    max_body_bytes: int = 4096,
    max_header_bytes: int = 4096,
) -> tuple[AppConfig, str]:
    admin_tok = generate_api_token().raw_token
    cfg = AppConfig(
        host="127.0.0.1",
        port=8787,
        db_path=tmp_path / "phase2.db",
        secret_key=generate_secret_key(),
        admin_token=admin_tok,
        sqlite_synchronous="NORMAL",
        max_body_bytes=max_body_bytes,
        max_header_bytes=max_header_bytes,
    )
    return cfg, admin_tok


@asynccontextmanager
async def _asgi_client(app: Starlette) -> AsyncIterator[httpx.AsyncClient]:
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client


@pytest.mark.asyncio()
async def test_rbac_endpoints_tokens_and_secret_non_disclosure(tmp_path: Path) -> None:
    cfg, admin_tok = _make_test_config(tmp_path)
    app = create_app(
        cfg,
        start_background_workers=False,
        clock_epoch=lambda: 1_740_000_000,
    )

    async with _asgi_client(app) as client:
        # Unauthenticated & bad token requests rejected (T-05)
        assert (await client.get("/api/v1/endpoints")).status_code == 401
        assert (
            await client.get("/api/v1/endpoints", headers={"Authorization": "Basic dXNlcjpwYXNz"})
        ).status_code == 401
        assert (
            await client.get("/api/v1/endpoints", headers={"Authorization": "Bearer hst_invalid"})
        ).status_code == 401

        admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

        # Malformed / empty JSON rejected cleanly
        assert (
            await client.post("/api/v1/endpoints", headers=admin_hdr, content=b"")
        ).status_code == 400
        assert (
            await client.post("/api/v1/endpoints", headers=admin_hdr, content=b"{bad")
        ).status_code == 400
        assert (
            await client.post("/api/v1/endpoints", headers=admin_hdr, content=b"[1,2]")
        ).status_code == 400

        # Stripe endpoint without signing_secret when reject_invalid_sig=True -> 400
        missing_sec = await client.post(
            "/api/v1/endpoints",
            headers=admin_hdr,
            json={
                "slug": "stripe-no-sec",
                "name": "Missing Sec",
                "provider": "stripe",
                "target_url": "https://api.example.com/stripe",
            },
        )
        assert missing_sec.status_code == 400
        assert missing_sec.json()["error"]["code"] == "signature_secret_required"

        # Unknown provider rejected cleanly with 400
        unimpl = await client.post(
            "/api/v1/endpoints",
            headers=admin_hdr,
            json={
                "slug": "unknown-vendor",
                "name": "Unknown",
                "provider": "nonexistent_provider",
                "target_url": "https://api.example.com/unknown",
            },
        )
        assert unimpl.status_code == 400
        assert unimpl.json()["error"]["code"] == "invalid_provider"

        # Create valid Stripe and GitHub endpoints
        raw_stripe_sec = "whsec_live_confidential_001"
        ep1 = await client.post(
            "/api/v1/endpoints",
            headers=admin_hdr,
            json={
                "slug": "stripe-billing",
                "name": "Stripe Billing",
                "provider": "stripe",
                "target_url": "https://api.example.com/stripe",
                "secrets": {"signing_secret": raw_stripe_sec},
            },
        )
        assert ep1.status_code == 201
        ep1_data = ep1.json()
        assert ep1_data["secrets_configured"] == ["signing_secret"]
        assert raw_stripe_sec not in ep1.text  # INV-09

        ep2 = await client.post(
            "/api/v1/endpoints",
            headers=admin_hdr,
            json={
                "slug": "gh-events",
                "name": "GitHub Events",
                "provider": "github",
                "target_url": "https://api.example.com/github",
                "secrets": {"signing_secret": "gh_sec_2"},
            },
        )
        assert ep2.status_code == 201
        ep2_id = ep2.json()["id"]

        # Duplicate slug returns 409
        dup = await client.post(
            "/api/v1/endpoints",
            headers=admin_hdr,
            json={
                "slug": "gh-events",
                "name": "GitHub Dup",
                "provider": "github",
                "target_url": "https://api.example.com/github",
                "secrets": {"signing_secret": "gh_sec_2"},
            },
        )
        assert dup.status_code == 409

        # Partial secret PATCH preserves existing signing_secret; null name rejected (not "None")
        patch_rot = await client.patch(
            "/api/v1/endpoints/stripe-billing",
            headers=admin_hdr,
            json={"secrets": {"downstream_signing_secret": "ds_key_99"}},
        )
        assert patch_rot.status_code == 200
        assert set(patch_rot.json()["secrets_configured"]) == {
            "signing_secret",
            "downstream_signing_secret",
        }
        assert (
            await client.patch(
                "/api/v1/endpoints/stripe-billing",
                headers=admin_hdr,
                json={"secrets": {"signing_secret": None}},
            )
        ).status_code == 400
        assert (
            await client.patch(
                "/api/v1/endpoints/stripe-billing",
                headers=admin_hdr,
                json={"name": None},
            )
        ).status_code == 400

        # Mint a scoped mcp_local token that can only see ep2
        tok_resp = await client.post(
            "/api/v1/tokens",
            headers=admin_hdr,
            json={
                "name": "scoped-mcp",
                "role": "mcp_local",
                "scoped_endpoint_ids": [ep2_id],
            },
        )
        assert tok_resp.status_code == 201
        mcp_raw_token = tok_resp.json()["token"]
        mcp_token_id = tok_resp.json()["id"]
        mcp_hdr = {"Authorization": f"Bearer {mcp_raw_token}"}

        # Token list hides raw token
        list_toks = await client.get("/api/v1/tokens", headers=admin_hdr)
        assert list_toks.status_code == 200
        assert mcp_raw_token not in list_toks.text

        # Scoped mcp_local sees only ep2, gets 403 on ep1, and 403 on POST /endpoints & /tokens
        visible = (await client.get("/api/v1/endpoints", headers=mcp_hdr)).json()["endpoints"]
        assert [e["slug"] for e in visible] == ["gh-events"]
        assert (
            await client.get("/api/v1/endpoints/stripe-billing", headers=mcp_hdr)
        ).status_code == 403
        assert (await client.get("/api/v1/endpoints/gh-events", headers=mcp_hdr)).status_code == 200
        assert (await client.post("/api/v1/endpoints", headers=mcp_hdr, json={})).status_code == 403
        assert (await client.get("/api/v1/tokens", headers=mcp_hdr)).status_code == 403

        # Revoking token immediately blocks access; revoking missing token returns 404
        assert (
            await client.delete(f"/api/v1/tokens/{mcp_token_id}", headers=admin_hdr)
        ).status_code == 200
        assert (
            await client.delete("/api/v1/tokens/tok_nonexistent", headers=admin_hdr)
        ).status_code == 404
        assert (await client.get("/api/v1/endpoints", headers=mcp_hdr)).status_code == 401


@pytest.mark.asyncio()
async def test_raw_byte_ingestion_durability_limits_and_rate_limiting(tmp_path: Path) -> None:
    fixed_ts = 1_740_000_000
    cfg, admin_tok = _make_test_config(tmp_path, max_body_bytes=2048)
    app = create_app(
        cfg,
        start_background_workers=False,
        clock_epoch=lambda: fixed_ts,
    )
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

    async with _asgi_client(app) as client:
        stripe_sec = "whsec_ingest_test_123"
        await client.post(
            "/api/v1/endpoints",
            headers=admin_hdr,
            json={
                "slug": "stripe-live",
                "name": "Stripe Live",
                "provider": "stripe",
                "target_url": "https://api.example.com/stripe",
                "rate_limit_rps": 4,
                "secrets": {"signing_secret": stripe_sec},
            },
        )
        await client.post(
            "/api/v1/endpoints",
            headers=admin_hdr,
            json={
                "slug": "raw-bin",
                "name": "Binary Generic",
                "provider": "generic",
                "target_url": "https://api.example.com/bin",
            },
        )

        # Unknown route and unknown endpoint return clean 404 JSON envelopes
        assert (await client.get("/unknown-route")).status_code == 404
        assert (await client.post("/in/missing-slug", content=b"{}")).status_code == 404

        # 1. Valid Stripe payload with unusual formatting preserved byte-for-byte (INV-01)
        raw_stripe = b'{\r\n  "id" : "evt_99",   "type": "checkout.session.completed"\r\n}'
        sig = hmac.new(
            stripe_sec.encode("utf-8"),
            f"{fixed_ts}.".encode("ascii") + raw_stripe,
            hashlib.sha256,
        ).hexdigest()

        r_ok = await client.post(
            "/in/stripe-live?env=prod",
            content=raw_stripe,
            headers={
                "Content-Type": "application/json",
                "Stripe-Signature": f"t={fixed_ts},v1={sig}",
            },
        )
        assert r_ok.status_code == 200
        ev_id = r_ok.json()["event_id"]

        stored = app.state.container.event_repo.get_by_id(ev_id)
        assert stored.raw_body == raw_stripe
        assert stored.query_string == "env=prod"
        assert stored.provider_event_id == "evt_99"
        assert stored.provider_event_type == "checkout.session.completed"
        assert stored.status == "queued"

        # Queue count reflected in GET /api/v1/endpoints/stripe-live
        ep_info = (await client.get("/api/v1/endpoints/stripe-live", headers=admin_hdr)).json()
        assert ep_info["queued_count"] == 1

        # 2. Invalid signature rejected with 401 and NOT stored
        r_bad = await client.post(
            "/in/stripe-live",
            content=raw_stripe + b" ",
            headers={"Stripe-Signature": f"t={fixed_ts},v1={sig}"},
        )
        assert r_bad.status_code == 401
        assert len(app.state.container.event_repo.search()) == 1

        # 3. GET/PUT rejected with 405 on Stripe; PUT + non-UTF8 binary body accepted on Generic
        assert (await client.get("/in/stripe-live")).status_code == 405
        assert (await client.put("/in/stripe-live", content=b"{}")).status_code == 405
        raw_binary = b"\x00\xff\xfe\x89PNG\r\n\x1a\n\x00\x01\x02"
        r_bin = await client.put("/in/raw-bin", content=raw_binary)
        assert r_bin.status_code == 200
        stored_bin = app.state.container.event_repo.get_by_id(r_bin.json()["event_id"])
        assert stored_bin.raw_body == raw_binary
        assert stored_bin.signature_valid == -1

        # 4. Audit capture mode (reject_invalid_sig=False) stores invalid sig with flag=0
        await client.post(
            "/api/v1/endpoints",
            headers=admin_hdr,
            json={
                "slug": "gh-audit",
                "name": "GH Audit",
                "provider": "github",
                "target_url": "https://api.example.com/gh",
                "reject_invalid_sig": False,
                "secrets": {"signing_secret": "gh_sec"},
            },
        )
        r_audit = await client.post("/in/gh-audit", content=b'{"audit":1}')
        assert r_audit.status_code == 200
        audit_ev = app.state.container.event_repo.get_by_id(r_audit.json()["event_id"])
        assert audit_ev.signature_valid == 0
        assert audit_ev.signature_error == "missing_signature_header"

        # 5. Oversized body (>2048 bytes) rejected with 413
        r_big = await client.post("/in/raw-bin", content=b"A" * 2049)
        assert r_big.status_code == 413

        # 6. Oversized headers (>4096 bytes) rejected with 431
        r_hdr = await client.post(
            "/in/raw-bin",
            content=b"{}",
            headers={"X-Huge-Header": "H" * 4200},
        )
        assert r_hdr.status_code == 431

        # 7. INV-03 Persist-Before-Acknowledge: simulated SQLite failure MUST return 503
        with patch.object(
            app.state.container.event_repo,
            "create",
            side_effect=StorageError("simulated disk full"),
        ):
            r_503 = await client.post("/in/raw-bin", content=b'{"ok":true}')
            assert r_503.status_code == 503
            assert r_503.headers["Retry-After"] == "5"

        # 8. Rate limit enforcement (stripe-live rate_limit_rps=4; 4 requests used above, 0 left)
        r_429 = await client.post(
            "/in/stripe-live",
            content=raw_stripe,
            headers={"Stripe-Signature": f"t={fixed_ts},v1={sig}"},
        )
        assert r_429.status_code == 429
        assert int(r_429.headers["Retry-After"]) >= 1

        # 9. Pause -> /in/{slug} 404; delete without purge -> 409, with purge -> 200
        await client.patch(
            "/api/v1/endpoints/raw-bin",
            headers=admin_hdr,
            json={"is_enabled": False},
        )
        assert (await client.post("/in/raw-bin", content=b"{}")).status_code == 404
        assert (
            await client.delete("/api/v1/endpoints/raw-bin", headers=admin_hdr)
        ).status_code == 409
        assert (
            await client.delete("/api/v1/endpoints/raw-bin?purge_events=true", headers=admin_hdr)
        ).status_code == 200


@pytest.mark.asyncio()
async def test_chunked_stream_without_content_length_aborts_at_max_body_bytes(
    tmp_path: Path,
) -> None:
    """Verify T-17: chunked streaming upload exceeding max_body_bytes aborts mid-stream with 413."""
    cfg, admin_tok = _make_test_config(tmp_path, max_body_bytes=1024)
    app = create_app(cfg)

    async with _asgi_client(app) as ac:
        create_resp = await ac.post(
            "/api/v1/endpoints",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={
                "slug": "stream-check",
                "name": "Stream Check",
                "provider": "generic",
                "target_url": "https://api.example.com/stream",
            },
        )
        assert create_resp.status_code == 201

        async def _chunk_bomb() -> AsyncIterator[bytes]:
            for _ in range(10):
                yield b"Z" * 300

        resp = await ac.post("/in/stream-check", content=_chunk_bomb())
        assert resp.status_code == 413
        assert app.state.container.event_repo.search() == []


def test_phase2_cli_endpoint_and_token_commands(tmp_path: Path) -> None:
    db_file = tmp_path / "cli_p2.db"

    # Missing required telegram secret returns exit code 2
    err_out = io.StringIO()
    assert (
        cli_main(
            [
                "endpoint",
                "create",
                "--slug",
                "tg-no-sec",
                "--provider",
                "telegram",
                "--target",
                "https://bot.example.com/tg",
                "--db",
                str(db_file),
            ],
            stdout=io.StringIO(),
            stderr=err_out,
        )
        == 2
    )
    assert "require secrets.signing_secret" in err_out.getvalue()

    # Create endpoint reading signing secret from stdin (zero secret in argv!)
    out = io.StringIO()
    rc = cli_main(
        [
            "endpoint",
            "create",
            "--slug",
            "tg-bot",
            "--provider",
            "telegram",
            "--target",
            "https://bot.example.com/tg",
            "--signing-secret-stdin",
            "--db",
            str(db_file),
        ],
        stdin=io.StringIO("tg_super_secret_token\n"),
        stdout=out,
    )
    assert rc == 0
    assert "Created endpoint tg-bot" in out.getvalue()

    list_out = io.StringIO()
    assert cli_main(["endpoint", "list", "--db", str(db_file)], stdout=list_out) == 0
    assert "tg-bot\ttelegram\tenabled" in list_out.getvalue()

    assert (
        cli_main(["endpoint", "pause", "tg-bot", "--db", str(db_file)], stdout=io.StringIO()) == 0
    )
    paused_out = io.StringIO()
    cli_main(["endpoint", "list", "--db", str(db_file)], stdout=paused_out)
    assert "paused" in paused_out.getvalue()

    assert (
        cli_main(["endpoint", "resume", "tg-bot", "--db", str(db_file)], stdout=io.StringIO()) == 0
    )
    assert (
        cli_main(["endpoint", "delete", "tg-bot", "--db", str(db_file)], stdout=io.StringIO()) == 0
    )

    # Token create -> list -> revoke
    tok_out = io.StringIO()
    assert (
        cli_main(
            [
                "token",
                "create",
                "--name",
                "ci-op",
                "--role",
                "operator",
                "--db",
                str(db_file),
            ],
            stdout=tok_out,
        )
        == 0
    )
    tok_lines = dict(
        line.split(": ", 1) for line in tok_out.getvalue().strip().splitlines() if ": " in line
    )
    tok_id = tok_lines["Token ID"]
    assert tok_lines["Secret"].startswith("hst_")

    tlist_out = io.StringIO()
    assert cli_main(["token", "list", "--db", str(db_file)], stdout=tlist_out) == 0
    assert f"{tok_id}\tci-op\toperator" in tlist_out.getvalue()
    assert tok_lines["Secret"] not in tlist_out.getvalue()

    assert cli_main(["token", "revoke", tok_id, "--db", str(db_file)], stdout=io.StringIO()) == 0


def test_phase2_cli_remote_server_mode(tmp_path: Path) -> None:
    """Verify CLI --server mode routes cleanly through /api/v1/endpoints and /api/v1/tokens."""
    cfg, admin_tok = _make_test_config(tmp_path)
    app = create_app(cfg)

    def _fake_request(
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        json: dict[str, Any] | None = None,
        timeout: float = 10.0,
    ) -> httpx.Response:
        _ = timeout
        path = url.removeprefix("http://remote")

        async def _call() -> httpx.Response:
            async with _asgi_client(app) as client:
                return await client.request(method, path, headers=headers, json=json)

        return asyncio.run(_call())

    with (
        patch("hooksplit.cli.main.httpx.request", side_effect=_fake_request),
        patch.dict(os.environ, {"HOOKSPLIT_TOKEN": admin_tok}, clear=False),
    ):
        out = io.StringIO()
        assert (
            cli_main(
                [
                    "endpoint",
                    "create",
                    "--slug",
                    "gh-remote",
                    "--provider",
                    "github",
                    "--target",
                    "https://app.example.com/gh",
                    "--signing-secret-stdin",
                    "--server",
                    "http://remote",
                ],
                stdin=io.StringIO("gh_remote_secret\n"),
                stdout=out,
            )
            == 0
        )
        assert "Created endpoint gh-remote" in out.getvalue()

        lout = io.StringIO()
        assert cli_main(["endpoint", "list", "--server", "http://remote"], stdout=lout) == 0
        assert "gh-remote\tgithub\tenabled" in lout.getvalue()

        assert (
            cli_main(
                ["endpoint", "pause", "gh-remote", "--server", "http://remote"],
                stdout=io.StringIO(),
            )
            == 0
        )
        assert (
            cli_main(
                ["endpoint", "resume", "gh-remote", "--server", "http://remote"],
                stdout=io.StringIO(),
            )
            == 0
        )
        assert (
            cli_main(
                ["endpoint", "delete", "gh-remote", "--server", "http://remote"],
                stdout=io.StringIO(),
            )
            == 0
        )

        tout = io.StringIO()
        assert (
            cli_main(
                [
                    "token",
                    "create",
                    "--name",
                    "remote-tap",
                    "--role",
                    "tap",
                    "--server",
                    "http://remote",
                ],
                stdout=tout,
            )
            == 0
        )
        tok_id = dict(
            line.split(": ", 1) for line in tout.getvalue().strip().splitlines() if ": " in line
        )["Token ID"]

        tlout = io.StringIO()
        assert cli_main(["token", "list", "--server", "http://remote"], stdout=tlout) == 0
        assert "remote-tap" in tlout.getvalue()

        assert (
            cli_main(
                ["token", "revoke", tok_id, "--server", "http://remote"],
                stdout=io.StringIO(),
            )
            == 0
        )
