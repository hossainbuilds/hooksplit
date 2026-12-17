"""Security test suite for Web Inspector Dashboard: XSS, CSP, CSRF, session auth & traversal."""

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
from hooksplit.crypto import PasswordHasher, generate_api_token, generate_secret_key
from hooksplit.network import PrivateTargetPolicy, SafeDeliveryClient
from hooksplit.ui import SESSION_COOKIE_NAME, UI_CSP_POLICY, LoginRateLimiter

_TEMPLATES_ROOT = Path(__file__).resolve().parents[2] / "src" / "hooksplit" / "ui" / "templates"
_CSRF_INPUT_RE = re.compile(r'name="csrf_token"\s+value="([0-9a-f]{64})"')


@asynccontextmanager
async def _ui_client(app: Starlette) -> AsyncIterator[httpx.AsyncClient]:
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client


def _extract_csrf(html_text: str) -> str:
    match = _CSRF_INPUT_RE.search(html_text)
    assert match is not None, "Expected 64-char hex csrf_token hidden input in rendered HTML"
    return match.group(1)


def test_templates_contain_zero_safe_filters_inline_handlers_or_external_cdns() -> None:
    html_files = sorted(_TEMPLATES_ROOT.glob("*.html"))
    assert len(html_files) >= 6

    forbidden_patterns = (
        "|safe",
        "| safe",
        "onclick=",
        "onload=",
        "onerror=",
        'style="',
    )
    ext_asset_re = re.compile(r'(?:src|href)\s*=\s*["\']https?://', re.IGNORECASE)
    for tpl_path in html_files:
        content = tpl_path.read_text(encoding="utf-8")
        lowered = content.lower()
        for pat in forbidden_patterns:
            assert pat not in lowered, f"Forbidden pattern {pat!r} found in {tpl_path.name}"
        assert ext_asset_re.search(content) is None, f"External asset URL found in {tpl_path.name}"


@pytest.mark.asyncio()
async def test_stored_xss_escaping_strict_csp_and_secret_masking(tmp_path: Path) -> None:
    hasher = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1)
    admin_pwd = "correct-horse-battery-99!"
    pwd_hash = hasher.hash_password(admin_pwd)
    admin_tok = generate_api_token().raw_token

    cfg = AppConfig(
        host="127.0.0.1",
        port=8787,
        db_path=tmp_path / "ui_xss.db",
        secret_key=generate_secret_key(),
        admin_password_hash=pwd_hash,
        admin_token=admin_tok,
        sqlite_synchronous="NORMAL",
    )

    # Downstream responds with malicious HTML 500 body attempting stored XSS (T-11)
    xss_downstream_body = b"<html><body><script>alert('downstream_xss')</script></body></html>"
    delivery_client = SafeDeliveryClient(
        policy=PrivateTargetPolicy(),
        transport_override=httpx.MockTransport(
            lambda _req: httpx.Response(
                500,
                content=xss_downstream_body,
                headers={"Content-Type": "text/html"},
            )
        ),
    )
    app = create_app(cfg, delivery_client=delivery_client, start_background_workers=False)

    raw_signing_secret = "whsec_TOP_SECRET_NEVER_RENDER_ME_999"
    try:
        async with _ui_client(app) as client:
            assert (
                await client.post(
                    "/api/v1/endpoints",
                    headers={"Authorization": f"Bearer {admin_tok}"},
                    json={
                        "slug": "xss-target",
                        "name": "XSS Target <script>alert('name')</script>",
                        "provider": "github",
                        "target_url": "https://app.example.com/hook",
                        "max_attempts": 1,
                        "secrets": {"signing_secret": raw_signing_secret},
                    },
                )
            ).status_code == 201

            # Send signed webhook containing XSS vectors in query, headers, and JSON body
            xss_payload = (
                b'{"comment":"<svg onload=fetch(\'/api/v1/tokens\')></svg>",'
                b'"script":"<script>alert(\'body_xss\')</script>"}'
            )
            gh_sig = (
                "sha256="
                + hmac.new(raw_signing_secret.encode(), xss_payload, hashlib.sha256).hexdigest()
            )
            ing_resp = await client.post(
                "/in/xss-target?evil=<script>alert('query_xss')</script>",
                content=xss_payload,
                headers={
                    "Content-Type": "application/json",
                    "X-Hub-Signature-256": gh_sig,
                    "X-GitHub-Event": "<img src=x onerror=alert('type_xss')>",
                    "X-Evil-Header": "<script>alert('hdr_xss')</script>",
                    "Authorization": "Bearer upstream_secret_jwt_should_redact",
                },
            )
            assert ing_resp.status_code == 200
            ev_id = ing_resp.json()["event_id"]

            # Run delivery worker once so the malicious HTML 500 response is stored in SQLite
            await app.state.container.delivery_worker.run_once()

            # Sign in via POST /ui/login
            login_resp = await client.post(
                "/ui/login",
                data={"credential": admin_pwd, "next": "/ui"},
            )
            assert login_resp.status_code == 303
            assert SESSION_COOKIE_NAME in client.cookies

            # 1. Inspect /ui overview: strict CSP + zero secret leakage
            ov_resp = await client.get("/ui")
            assert ov_resp.status_code == 200
            assert ov_resp.headers["content-security-policy"] == UI_CSP_POLICY
            assert ov_resp.headers["x-content-type-options"] == "nosniff"
            assert ov_resp.headers["x-frame-options"] == "DENY"
            assert raw_signing_secret not in ov_resp.text
            assert "signing_secret: [MASKED]" in ov_resp.text

            # 2. Inspect /ui/events/{ev_id}: every XSS vector MUST be HTML-entity escaped!
            det_resp = await client.get(f"/ui/events/{ev_id}")
            assert det_resp.status_code == 200
            assert det_resp.headers["content-security-policy"] == UI_CSP_POLICY
            html = det_resp.text

            assert "<script>alert('query_xss')</script>" not in html
            assert "<script>alert('hdr_xss')</script>" not in html
            assert "<script>alert('body_xss')</script>" not in html
            assert "<script>alert('downstream_xss')</script>" not in html
            assert "<svg onload=" not in html
            assert "<img src=x onerror=" not in html
            assert "upstream_secret_jwt_should_redact" not in html

            assert "&lt;script&gt;alert(" in html
            assert "&lt;svg onload=" in html
            assert "[REDACTED]" in html
    finally:
        await delivery_client.aclose()


@pytest.mark.asyncio()
async def test_csrf_origin_defenses_open_redirect_rate_limit_and_traversal(
    tmp_path: Path,
) -> None:
    clock_mono = [1000.0]
    admin_tok = generate_api_token().raw_token
    cfg = AppConfig(
        host="127.0.0.1",
        port=8787,
        db_path=tmp_path / "ui_csrf.db",
        secret_key=generate_secret_key(),
        admin_token=admin_tok,
        sqlite_synchronous="NORMAL",
    )
    limiter = LoginRateLimiter(
        max_attempts=3,
        window_seconds=60.0,
        clock_monotonic=lambda: clock_mono[0],
    )
    delivery_client = SafeDeliveryClient(
        policy=PrivateTargetPolicy(),
        transport_override=httpx.MockTransport(lambda _r: httpx.Response(200)),
    )
    app = create_app(
        cfg,
        delivery_client=delivery_client,
        login_limiter=limiter,
        start_background_workers=False,
    )

    try:
        async with _ui_client(app) as client:
            # 1. Static assets served cleanly; path traversal rejected with 404 + CSP (T-14)
            css_ok = await client.get("/ui/static/app.css")
            assert css_ok.status_code == 200
            assert css_ok.headers["content-security-policy"] == UI_CSP_POLICY
            js_ok = await client.get("/ui/static/htmx.min.js")
            assert js_ok.status_code == 200
            assert len(js_ok.content) > 10_000

            for bad_path in (
                "/ui/static/../../ui_csrf.db",
                "/ui/static/..%2froutes.py",
                "/ui/static/evil.js",
            ):
                tr_resp = await client.get(bad_path)
                assert tr_resp.status_code == 404
                assert tr_resp.headers["content-security-policy"] == UI_CSP_POLICY

            # 2. Cross-site login POST blocked by Sec-Fetch-Site / Origin check (T-12)
            xsite_login = await client.post(
                "/ui/login",
                data={"credential": admin_tok},
                headers={"Sec-Fetch-Site": "cross-site"},
            )
            assert xsite_login.status_code == 403

            # 3. Login rate limiter blocks brute force after 3 wrong attempts
            for _ in range(3):
                bad = await client.post("/ui/login", data={"credential": "wrong-pass"})
                assert bad.status_code == 401
            throttled = await client.post("/ui/login", data={"credential": admin_tok})
            assert throttled.status_code == 429
            assert "retry-after" in throttled.headers

            # Advance monotonic clock past 60s window -> login succeeds; open redirect sanitized!
            clock_mono[0] += 61.0
            # Verify HTTPS X-Forwarded-Proto sets Secure cookie flag
            https_login = await client.post(
                "/ui/login",
                data={"credential": admin_tok, "next": "https://evil.example/phish"},
                headers={"X-Forwarded-Proto": "https"},
            )
            assert https_login.status_code == 303
            assert https_login.headers["location"] == "/ui"
            set_cookie_hdr = https_login.headers["set-cookie"].lower()
            assert "httponly" in set_cookie_hdr
            assert "samesite=strict" in set_cookie_hdr
            assert "secure" in set_cookie_hdr

            # Now sign in over http://test so httpx sends non-Secure cookie on http://test requests
            client.cookies.clear()
            ok_login = await client.post(
                "/ui/login",
                data={"credential": admin_tok, "next": "//evil.example/phish"},
            )
            assert ok_login.status_code == 303
            assert ok_login.headers["location"] == "/ui"

            saved_cookie = client.cookies.get(SESSION_COOKIE_NAME)
            assert saved_cookie is not None

            # 4. State-mutating POST without CSRF token or with forged CSRF token -> 403 (T-12)
            no_csrf = await client.post(
                "/ui/endpoints",
                data={
                    "slug": "csrf-ep",
                    "provider": "generic",
                    "target_url": "https://example.com/hook",
                },
            )
            assert no_csrf.status_code == 403

            bad_csrf = await client.post(
                "/ui/endpoints",
                data={
                    "csrf_token": "0" * 64,
                    "slug": "csrf-ep",
                    "provider": "generic",
                    "target_url": "https://example.com/hook",
                },
            )
            assert bad_csrf.status_code == 403

            # Cross-origin Origin header even WITH valid CSRF token -> 403
            ov_html = (await client.get("/ui")).text
            valid_csrf = _extract_csrf(ov_html)
            bad_origin = await client.post(
                "/ui/endpoints",
                data={
                    "csrf_token": valid_csrf,
                    "slug": "csrf-ep",
                    "provider": "generic",
                    "target_url": "https://example.com/hook",
                },
                headers={"Origin": "https://attacker.example"},
            )
            assert bad_origin.status_code == 403

            # 5. Logout revokes session server-side so replaying saved_cookie fails!
            logout_resp = await client.post("/ui/logout", data={"csrf_token": valid_csrf})
            assert logout_resp.status_code == 303
            client.cookies.set(SESSION_COOKIE_NAME, saved_cookie, path="/ui")
            after_logout = await client.get("/ui")
            assert after_logout.status_code == 303
            assert after_logout.headers["location"].startswith("/ui/login")
    finally:
        await delivery_client.aclose()
