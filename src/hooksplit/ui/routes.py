"""Server-rendered Jinja2 + local HTMX Web Inspector Dashboard routes (INV-06, INV-09, INV-11)."""

from __future__ import annotations

import asyncio
import datetime
import json
import sqlite3
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast
from urllib.parse import parse_qs, quote

import jinja2
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from hooksplit import __version__
from hooksplit.api.auth import extract_client_ip
from hooksplit.config import AppConfig
from hooksplit.crypto import PasswordHasher
from hooksplit.engine.worker import DeliveryWorker
from hooksplit.exceptions import (
    ConflictError,
    NotFoundError,
    SSRFBlockedError,
    StorageError,
)
from hooksplit.network import validate_loopback_only_url
from hooksplit.providers import get_provider_adapter, supported_provider_names
from hooksplit.storage import (
    DEFAULT_REDACTED_HEADERS,
    ApiTokenRepository,
    AuditLogRepository,
    DeliveryMode,
    EndpointCreateInput,
    EndpointRepository,
    EndpointSecrets,
    EndpointUpdateInput,
    EventRepository,
    EventStatus,
    ProviderName,
    SQLiteEngine,
    redact_payload_for_text_view,
)
from hooksplit.storage.models import VALID_DELIVERY_MODES, VALID_PROVIDERS
from hooksplit.tap import TapHub
from hooksplit.ui.auth import (
    SESSION_COOKIE_NAME,
    LoginRateLimiter,
    SessionManager,
    UISession,
    authenticate_ui_credential,
    is_https_request,
)
from hooksplit.ui.csrf import derive_csrf_token, verify_csrf_token, verify_same_origin_post

_UI_DIR = Path(__file__).resolve().parent
_TEMPLATES_DIR = _UI_DIR / "templates"
_STATIC_DIR = _UI_DIR / "static"

_ALLOWED_STATIC_FILES: Mapping[str, str] = {
    "app.css": "text/css; charset=utf-8",
    "htmx.min.js": "application/javascript; charset=utf-8",
}

_UI_EVENT_STATUSES: tuple[str, ...] = (
    "queued",
    "delivering",
    "delivering_sync",
    "retry_scheduled",
    "delivered",
    "dead_letter",
    "failed_sync",
    "rejected",
)

UI_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

_MAX_FORM_BYTES = 65_536
_MAX_FORM_FIELDS = 64


class _FormPayloadError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def create_jinja_env() -> jinja2.Environment:
    """Create strict auto-escaping Jinja2 environment (INV-11: zero unescaped HTML)."""
    return jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=jinja2.select_autoescape(
            enabled_extensions=("html", "htm", "xml"),
            default=True,
            default_for_string=True,
        ),
        enable_async=False,
    )


def apply_ui_security_headers(response: Response, *, cacheable_static: bool = False) -> Response:
    """Attach mandatory CSP, clickjacking, and MIME-sniffing defenses (INV-11)."""
    response.headers["Content-Security-Policy"] = UI_CSP_POLICY
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    # 'same-origin' blocks cross-origin referrer leaks while preserving same-origin POST Origin.
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "public, max-age=3600" if cacheable_static else "no-store"
    return response


def _sanitize_next_path(raw_next: str | None) -> str:
    if not raw_next:
        return "/ui"
    cleaned = raw_next.strip()
    if (
        not cleaned.startswith("/ui")
        or cleaned.startswith("//")
        or cleaned.startswith("/\\")
        or "://" in cleaned
        or "\r" in cleaned
        or "\n" in cleaned
    ):
        return "/ui"
    return cleaned


def _format_utc_ms(epoch_ms: int) -> str:
    dt = datetime.datetime.fromtimestamp(epoch_ms / 1000.0, tz=datetime.UTC)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


async def _read_bounded_form(request: Request) -> dict[str, str]:
    buf = bytearray()
    async for chunk in request.stream():
        if not chunk:
            continue
        if len(buf) + len(chunk) > _MAX_FORM_BYTES:
            raise _FormPayloadError(413, "Form submission exceeds 64 KiB limit")
        buf.extend(chunk)
    if not buf:
        return {}
    try:
        decoded = bytes(buf).decode("utf-8")
        parsed = parse_qs(
            decoded,
            keep_blank_values=True,
            strict_parsing=False,
            max_num_fields=_MAX_FORM_FIELDS,
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise _FormPayloadError(400, f"Malformed form payload: {exc}") from exc
    return {k: (vals[0] if vals else "") for k, vals in parsed.items()}


def _fetch_queue_counts(conn: sqlite3.Connection) -> dict[str, tuple[int, int]]:
    rows = conn.execute(
        """
        SELECT endpoint_id,
               SUM(
                   CASE
                       WHEN status IN ('queued', 'retry_scheduled', 'delivering') THEN 1
                       ELSE 0
                   END
               ) AS q_cnt,
               SUM(CASE WHEN status = 'dead_letter' THEN 1 ELSE 0 END) AS dlq_cnt
        FROM events
        GROUP BY endpoint_id;
        """
    ).fetchall()
    return {
        str(row["endpoint_id"]): (int(row["q_cnt"] or 0), int(row["dlq_cnt"] or 0)) for row in rows
    }


def _sanitize_flash_query(raw_msg: str | None) -> str | None:
    if not raw_msg:
        return None
    cleaned = raw_msg.strip()
    if not cleaned or len(cleaned) > 160 or "://" in cleaned:
        return None
    return cleaned


def _is_db_token_active(conn: sqlite3.Connection, token_id: str, now_ms: int) -> bool:
    row = conn.execute(
        """
        SELECT 1 FROM api_tokens
        WHERE id = ?
          AND revoked_at_ms IS NULL
          AND (expires_at_ms IS NULL OR expires_at_ms > ?);
        """,
        (token_id, now_ms),
    ).fetchone()
    return row is not None


def _has_any_active_admin_token(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        """
        SELECT 1 FROM api_tokens
        WHERE revoked_at_ms IS NULL AND role IN ('admin', 'operator')
        LIMIT 1;
        """
    ).fetchone()
    return row is not None


@dataclass(slots=True)
class UIDependencies:
    """Bundled services used by Web Inspector route handlers."""

    config: AppConfig
    jinja_env: jinja2.Environment
    session_manager: SessionManager
    login_limiter: LoginRateLimiter
    password_hasher: PasswordHasher
    sqlite_engine: SQLiteEngine
    endpoint_repo: EndpointRepository
    event_repo: EventRepository
    token_repo: ApiTokenRepository
    audit_repo: AuditLogRepository
    delivery_worker: DeliveryWorker
    tap_hub: TapHub
    clock_ms: Callable[[], int] = lambda: int(time.time() * 1000)


def _render_html(
    deps: UIDependencies,
    template_name: str,
    context: Mapping[str, Any],
    *,
    session: UISession | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    tpl = deps.jinja_env.get_template(template_name)
    full_ctx: dict[str, Any] = {
        "version": __version__,
        "session": session,
        "csrf_token": derive_csrf_token(session) if session is not None else "",
        **context,
    }
    rendered = tpl.render(full_ctx)
    resp = HTMLResponse(rendered, status_code=status_code)
    apply_ui_security_headers(resp)
    return resp


def _redirect_to_login(request: Request) -> RedirectResponse:
    path_q = request.url.path
    if request.url.query:
        path_q = f"{path_q}?{request.url.query}"
    safe_next = _sanitize_next_path(path_q)
    resp = RedirectResponse(f"/ui/login?next={quote(safe_next, safe='/')}", status_code=303)
    apply_ui_security_headers(resp)
    return resp


def _redirect_ui(location: str) -> RedirectResponse:
    resp = RedirectResponse(_sanitize_next_path(location), status_code=303)
    apply_ui_security_headers(resp)
    return resp


async def _get_authenticated_session(request: Request, deps: UIDependencies) -> UISession | None:
    raw_cookie = request.cookies.get(SESSION_COOKIE_NAME)
    session = deps.session_manager.verify_cookie(raw_cookie)
    if session is None:
        return None
    if session.actor.startswith("tok_"):
        now_ms = deps.clock_ms()
        is_active = await deps.sqlite_engine.read(
            lambda conn: _is_db_token_active(conn, session.actor, now_ms)
        )
        if not is_active:
            return None
    return session


async def _require_post_session_and_csrf(
    request: Request,
    deps: UIDependencies,
    *,
    require_admin: bool = False,
) -> tuple[UISession | None, dict[str, str] | None, Response | None]:
    if not verify_same_origin_post(request):
        return (
            None,
            None,
            _render_html(
                deps,
                "login.html",
                {
                    "auth_configured": True,
                    "next_path": "/ui",
                    "flash_error": "Cross-origin POST request blocked by CSRF origin guard.",
                },
                status_code=403,
            ),
        )

    session = await _get_authenticated_session(request, deps)
    if session is None:
        return (
            None,
            None,
            _render_html(
                deps,
                "login.html",
                {
                    "auth_configured": True,
                    "next_path": "/ui",
                    "flash_error": "Session required or expired; sign in first.",
                },
                status_code=403,
            ),
        )

    try:
        form = await _read_bounded_form(request)
    except _FormPayloadError as exc:
        return (
            None,
            None,
            _render_html(
                deps,
                "overview.html",
                {
                    "nav": "overview",
                    "flash_error": exc.message,
                    "endpoints": [],
                    "total_endpoints": 0,
                    "total_queued": 0,
                    "total_dlq": 0,
                    "active_taps": 0,
                },
                session=session,
                status_code=exc.status_code,
            ),
        )

    submitted_csrf = form.get("csrf_token") or request.headers.get("x-csrf-token")
    if not verify_csrf_token(session, submitted_csrf):
        return (
            None,
            None,
            _render_html(
                deps,
                "overview.html",
                {
                    "nav": "overview",
                    "flash_error": "Invalid or missing CSRF token.",
                    "endpoints": [],
                    "total_endpoints": 0,
                    "total_queued": 0,
                    "total_dlq": 0,
                    "active_taps": 0,
                },
                session=session,
                status_code=403,
            ),
        )

    if require_admin and session.role != "admin":
        return (
            None,
            None,
            _render_html(
                deps,
                "overview.html",
                {
                    "nav": "overview",
                    "flash_error": "Admin role is required for this action.",
                    "endpoints": [],
                    "total_endpoints": 0,
                    "total_queued": 0,
                    "total_dlq": 0,
                    "active_taps": 0,
                },
                session=session,
                status_code=403,
            ),
        )

    return session, form, None


async def handle_ui_static(request: Request) -> Response:
    """Serve bundled self-hosted CSS and HTMX assets with strict traversal checks (T-14)."""
    filename = str(request.path_params.get("filename", "")).strip()
    media_type = _ALLOWED_STATIC_FILES.get(filename)
    if media_type is None or ".." in filename or "/" in filename or "\\" in filename:
        resp = Response("Static asset not found", status_code=404, media_type="text/plain")
        return apply_ui_security_headers(resp)

    static_root = _STATIC_DIR.resolve()
    candidate = (static_root / filename).resolve()
    if not candidate.is_relative_to(static_root) or not candidate.is_file():
        resp = Response("Static asset not found", status_code=404, media_type="text/plain")
        return apply_ui_security_headers(resp)

    content = await asyncio.to_thread(candidate.read_bytes)
    resp = Response(content=content, status_code=200, media_type=media_type)
    return apply_ui_security_headers(resp, cacheable_static=True)


async def handle_ui_login(request: Request, *, deps: UIDependencies) -> Response:
    """Render GET /ui/login and authenticate POST /ui/login with IP rate limiting."""
    has_db_tokens = await deps.sqlite_engine.read(_has_any_active_admin_token)
    auth_configured = bool(
        deps.config.admin_password_hash or deps.config.admin_token or has_db_tokens
    )

    if request.method == "GET":
        existing = await _get_authenticated_session(request, deps)
        next_path = _sanitize_next_path(request.query_params.get("next"))
        if existing is not None:
            return _redirect_ui(next_path)
        return _render_html(
            deps,
            "login.html",
            {
                "auth_configured": auth_configured,
                "next_path": next_path,
            },
        )

    # POST /ui/login
    if not verify_same_origin_post(request):
        return _render_html(
            deps,
            "login.html",
            {
                "auth_configured": auth_configured,
                "next_path": "/ui",
                "flash_error": "Cross-origin login request rejected.",
            },
            status_code=403,
        )

    client_ip = extract_client_ip(request)
    allowed, retry_after = deps.login_limiter.check_and_record(client_ip)
    if not allowed:
        limited_resp = _render_html(
            deps,
            "login.html",
            {
                "auth_configured": auth_configured,
                "next_path": "/ui",
                "flash_error": f"Too many login attempts. Retry in {retry_after} seconds.",
            },
            status_code=429,
        )
        limited_resp.headers["Retry-After"] = str(retry_after)
        return limited_resp

    try:
        form = await _read_bounded_form(request)
    except _FormPayloadError as exc:
        return _render_html(
            deps,
            "login.html",
            {
                "auth_configured": auth_configured,
                "next_path": "/ui",
                "flash_error": exc.message,
            },
            status_code=exc.status_code,
        )

    next_path = _sanitize_next_path(form.get("next"))
    credential = form.get("credential", "")
    principal = await authenticate_ui_credential(
        credential,
        config=deps.config,
        token_repo=deps.token_repo,
        password_hasher=deps.password_hasher,
    )
    if principal is None:
        return _render_html(
            deps,
            "login.html",
            {
                "auth_configured": auth_configured,
                "next_path": next_path,
                "flash_error": "Invalid password or API token.",
            },
            status_code=401,
        )

    deps.login_limiter.reset(client_ip)
    session, cookie_val = deps.session_manager.create_session(principal)
    await asyncio.to_thread(
        lambda: deps.audit_repo.append(
            actor=principal.actor,
            action="ui.login",
            target_type="session",
            target_id=session.session_id,
            detail={"role": principal.role},
            client_ip=client_ip,
        )
    )

    redirect = _redirect_ui(next_path)
    redirect.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=cookie_val,
        max_age=deps.session_manager.ttl_seconds,
        path="/ui",
        httponly=True,
        samesite="strict",
        secure=is_https_request(request),
    )
    return redirect


async def handle_ui_logout(request: Request, *, deps: UIDependencies) -> Response:
    """Revoke active UI session and clear session cookie (POST /ui/logout)."""
    session, _form, err = await _require_post_session_and_csrf(request, deps)
    if err is not None or session is None:
        return err or _redirect_to_login(request)

    deps.session_manager.revoke(session.session_id)
    redirect = _redirect_ui("/ui/login")
    redirect.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/ui",
        httponly=True,
        samesite="strict",
        secure=is_https_request(request),
    )
    return redirect


async def handle_ui_overview(
    request: Request,
    *,
    deps: UIDependencies,
    flash_error: str | None = None,
    flash_notice: str | None = None,
    status_code: int = 200,
) -> Response:
    """Render GET /ui endpoints, circuit health, and DLQ overview."""
    session = await _get_authenticated_session(request, deps)
    if session is None:
        return _redirect_to_login(request)

    all_eps = await asyncio.to_thread(deps.endpoint_repo.list_all)
    counts_map = await deps.sqlite_engine.read(_fetch_queue_counts)

    visible_items: list[dict[str, Any]] = []
    total_q = 0
    total_dlq = 0
    for ep in all_eps:
        if not session.can_access_endpoint(ep.id):
            continue
        q_cnt, dlq_cnt = counts_map.get(ep.id, (0, 0))
        total_q += q_cnt
        total_dlq += dlq_cnt
        visible_items.append(
            {
                "id": ep.id,
                "slug": ep.slug,
                "name": ep.name,
                "provider": ep.provider,
                "delivery_mode": ep.delivery_mode,
                "target_url": ep.target_url,
                "secrets_configured": ep.secrets_configured,
                "circuit_state": ep.circuit_state,
                "consecutive_failures": ep.consecutive_failures,
                "is_enabled": ep.is_enabled,
                "queued_count": q_cnt,
                "dead_letter_count": dlq_cnt,
            }
        )

    notice = flash_notice or _sanitize_flash_query(request.query_params.get("notice"))
    err = flash_error or _sanitize_flash_query(request.query_params.get("error"))
    return _render_html(
        deps,
        "overview.html",
        {
            "nav": "overview",
            "endpoints": visible_items,
            "total_endpoints": len(visible_items),
            "total_queued": total_q,
            "total_dlq": total_dlq,
            "active_taps": deps.tap_hub.active_subscriber_count,
            "flash_notice": notice,
            "flash_error": err,
        },
        session=session,
        status_code=status_code,
    )


async def handle_ui_endpoint_new(request: Request, *, deps: UIDependencies) -> Response:
    """Render GET /ui/endpoints/new creation form (admin only)."""
    session = await _get_authenticated_session(request, deps)
    if session is None:
        return _redirect_to_login(request)
    if session.role != "admin":
        return await handle_ui_overview(
            request,
            deps=deps,
            flash_error="Admin role is required to create endpoints.",
            status_code=403,
        )

    return _render_html(
        deps,
        "endpoint_new.html",
        {
            "nav": "overview",
            "providers": list(supported_provider_names()),
        },
        session=session,
    )


async def handle_ui_endpoint_create(request: Request, *, deps: UIDependencies) -> Response:
    """Process POST /ui/endpoints creation form (admin + CSRF guarded)."""
    session, form, err = await _require_post_session_and_csrf(
        request,
        deps,
        require_admin=True,
    )
    if err is not None or session is None or form is None:
        return err or _redirect_to_login(request)

    slug = form.get("slug", "").strip().lower()
    name = (form.get("name", "").strip() or slug)[:120]
    provider_raw = form.get("provider", "").strip().lower()
    target_url = form.get("target_url", "").strip()
    mode_raw = form.get("delivery_mode", "").strip().lower()
    default_mode = "sync_passthrough" if provider_raw == "discord" else "async_queue"
    effective_mode = mode_raw or default_mode
    reject_invalid = form.get("reject_invalid_sig", "") == "true"

    if provider_raw not in VALID_PROVIDERS:
        return _render_html(
            deps,
            "endpoint_new.html",
            {
                "nav": "overview",
                "providers": list(supported_provider_names()),
                "flash_error": f"Unknown provider {provider_raw!r}.",
            },
            session=session,
            status_code=400,
        )
    if effective_mode not in VALID_DELIVERY_MODES:
        return _render_html(
            deps,
            "endpoint_new.html",
            {
                "nav": "overview",
                "providers": list(supported_provider_names()),
                "flash_error": f"Unknown delivery mode {effective_mode!r}.",
            },
            session=session,
            status_code=400,
        )

    secrets = EndpointSecrets(
        signing_secret=form.get("signing_secret", "").strip() or None,
        verify_token=form.get("verify_token", "").strip() or None,
        public_key_hex=form.get("public_key_hex", "").strip() or None,
    )
    adapter = get_provider_adapter(provider_raw)
    sec_err = adapter.validate_secrets_config(secrets, reject_invalid_sig=reject_invalid)
    if sec_err is not None:
        return _render_html(
            deps,
            "endpoint_new.html",
            {
                "nav": "overview",
                "providers": list(supported_provider_names()),
                "flash_error": sec_err,
            },
            session=session,
            status_code=400,
        )

    create_in = EndpointCreateInput(
        slug=slug,
        name=name,
        provider=cast(ProviderName, provider_raw),
        target_url=target_url,
        secrets=secrets,
        delivery_mode=cast(DeliveryMode, effective_mode),
        reject_invalid_sig=reject_invalid,
        redact_headers=tuple(sorted(DEFAULT_REDACTED_HEADERS)),
    )
    try:
        created = await asyncio.to_thread(deps.endpoint_repo.create, create_in)
    except (ConflictError, StorageError) as exc:
        return _render_html(
            deps,
            "endpoint_new.html",
            {
                "nav": "overview",
                "providers": list(supported_provider_names()),
                "flash_error": str(exc),
            },
            session=session,
            status_code=400,
        )

    await asyncio.to_thread(
        lambda: deps.audit_repo.append(
            actor=session.actor,
            action="ui.endpoint_create",
            target_type="endpoint",
            target_id=created.id,
            detail={"slug": created.slug, "provider": created.provider},
            client_ip=extract_client_ip(request),
        )
    )
    return _redirect_ui(f"/ui?notice={quote(f'Created endpoint {created.slug}')}")


async def handle_ui_endpoint_toggle(request: Request, *, deps: UIDependencies) -> Response:
    """Pause or resume an endpoint (POST /ui/endpoints/{slug}/toggle)."""
    session, _form, err = await _require_post_session_and_csrf(
        request,
        deps,
        require_admin=True,
    )
    if err is not None or session is None:
        return err or _redirect_to_login(request)

    slug = str(request.path_params.get("slug", "")).strip().lower()
    try:
        existing = await asyncio.to_thread(deps.endpoint_repo.get_by_slug, slug)
        updated = await asyncio.to_thread(
            deps.endpoint_repo.update_by_slug,
            slug,
            EndpointUpdateInput(is_enabled=not existing.is_enabled),
        )
    except NotFoundError as exc:
        return await handle_ui_overview(
            request,
            deps=deps,
            flash_error=str(exc),
            status_code=404,
        )

    state_word = "Resumed" if updated.is_enabled else "Paused"
    await asyncio.to_thread(
        lambda: deps.audit_repo.append(
            actor=session.actor,
            action="ui.endpoint_toggle",
            target_type="endpoint",
            target_id=updated.id,
            detail={"slug": slug, "is_enabled": updated.is_enabled},
            client_ip=extract_client_ip(request),
        )
    )
    return _redirect_ui(f"/ui?notice={quote(f'{state_word} endpoint {slug}')}")


async def handle_ui_endpoint_replay_dlq(request: Request, *, deps: UIDependencies) -> Response:
    """Batch-requeue dead-letter events for an endpoint (POST /ui/endpoints/{slug}/replay-dlq)."""
    session, form, err = await _require_post_session_and_csrf(
        request,
        deps,
        require_admin=True,
    )
    if err is not None or session is None or form is None:
        return err or _redirect_to_login(request)

    if form.get("confirm_production") != "true":
        return await handle_ui_overview(
            request,
            deps=deps,
            flash_error="Explicit production confirmation is required to replay DLQ events.",
            status_code=400,
        )

    slug = str(request.path_params.get("slug", "")).strip().lower()
    try:
        endpoint = await asyncio.to_thread(deps.endpoint_repo.get_by_slug, slug)
    except NotFoundError as exc:
        return await handle_ui_overview(
            request,
            deps=deps,
            flash_error=str(exc),
            status_code=404,
        )

    now_ms = deps.clock_ms()
    requeued = await asyncio.to_thread(
        deps.event_repo.requeue_dead_letters,
        endpoint_id=endpoint.id,
        max_events=100,
        now_ms=now_ms,
    )
    if requeued:
        deps.delivery_worker.notify()

    await asyncio.to_thread(
        lambda: deps.audit_repo.append(
            actor=session.actor,
            action="ui.endpoint_replay_dlq",
            target_type="endpoint",
            target_id=endpoint.id,
            detail={"slug": slug, "requeued_count": len(requeued)},
            client_ip=extract_client_ip(request),
        )
    )
    msg = f"Requeued {len(requeued)} dead-letter event(s) for {slug}"
    return _redirect_ui(f"/ui?notice={quote(msg)}")


async def handle_ui_events(request: Request, *, deps: UIDependencies) -> Response:
    """Render GET /ui/events FTS5 search view (or HTMX table partial on HX-Request)."""
    session = await _get_authenticated_session(request, deps)
    if session is None:
        return _redirect_to_login(request)

    qp = request.query_params
    filter_q = qp.get("q", "").strip()
    filter_ep_slug = qp.get("endpoint_slug", "").strip().lower()
    filter_status = qp.get("status", "").strip().lower()
    raw_cursor = qp.get("cursor", "").strip()

    all_eps = await asyncio.to_thread(deps.endpoint_repo.list_all)
    accessible_eps = [ep for ep in all_eps if session.can_access_endpoint(ep.id)]
    slug_by_id = {ep.id: ep.slug for ep in accessible_eps}

    endpoint_id_filter: str | None = None
    flash_err: str | None = None
    if filter_ep_slug:
        matched_ep = next((ep for ep in accessible_eps if ep.slug == filter_ep_slug), None)
        if matched_ep is None:
            flash_err = f"Endpoint {filter_ep_slug!r} not found or outside session scope."
        else:
            endpoint_id_filter = matched_ep.id

    status_filter: EventStatus | None = None
    if filter_status:
        if filter_status in _UI_EVENT_STATUSES:
            status_filter = cast(EventStatus, filter_status)
        else:
            flash_err = f"Invalid status filter {filter_status!r}."

    before_ms: int | None = None
    before_id: str | None = None
    if raw_cursor:
        ts_part, sep, id_part = raw_cursor.partition(":")
        if sep and ts_part.isdigit() and id_part:
            before_ms = int(ts_part)
            before_id = id_part

    limit = 25
    if flash_err is not None and filter_ep_slug and endpoint_id_filter is None:
        events_raw = []
    else:
        events_raw = await asyncio.to_thread(
            lambda: deps.event_repo.search(
                endpoint_id=endpoint_id_filter,
                allowed_endpoint_ids=session.scoped_endpoint_ids,
                status=status_filter,
                fts_query=filter_q or None,
                before_received_ms=before_ms,
                before_id=before_id,
                limit=limit,
            )
        )

    next_cursor = (
        f"{events_raw[-1].received_at_ms}:{events_raw[-1].id}" if len(events_raw) == limit else None
    )
    rows = [
        {
            "id": ev.id,
            "endpoint_slug": slug_by_id.get(ev.endpoint_id, ""),
            "provider": ev.provider,
            "provider_event_type": ev.provider_event_type,
            "signature_valid": ev.signature_valid,
            "status": ev.status,
            "attempt_count": ev.attempt_count,
            "body_size_bytes": ev.body_size_bytes,
            "received_iso": _format_utc_ms(ev.received_at_ms),
        }
        for ev in events_raw
    ]

    ctx = {
        "nav": "events",
        "events": rows,
        "endpoints": accessible_eps,
        "statuses": _UI_EVENT_STATUSES,
        "filter_q": filter_q,
        "filter_endpoint": filter_ep_slug,
        "filter_status": filter_status,
        "next_cursor": next_cursor,
        "flash_error": flash_err,
    }
    if request.headers.get("hx-request", "").strip().lower() == "true":
        return _render_html(deps, "_events_table.html", ctx, session=session)
    return _render_html(deps, "events.html", ctx, session=session)


async def handle_ui_event_detail(
    request: Request,
    *,
    deps: UIDependencies,
    flash_error: str | None = None,
    flash_notice: str | None = None,
    status_code: int = 200,
) -> Response:
    """Render GET /ui/events/{event_id} auto-escaped payload & attempts inspector."""
    session = await _get_authenticated_session(request, deps)
    if session is None:
        return _redirect_to_login(request)

    event_id = str(request.path_params.get("event_id", "")).strip()
    try:
        event = await asyncio.to_thread(deps.event_repo.get_by_id, event_id)
    except NotFoundError:
        return _render_html(
            deps,
            "events.html",
            {
                "nav": "events",
                "events": [],
                "endpoints": [],
                "statuses": _UI_EVENT_STATUSES,
                "filter_q": "",
                "filter_endpoint": "",
                "filter_status": "",
                "next_cursor": None,
                "flash_error": f"Event {event_id!r} not found.",
            },
            session=session,
            status_code=404,
        )

    if not session.can_access_endpoint(event.endpoint_id):
        return await handle_ui_overview(
            request,
            deps=deps,
            flash_error="Event endpoint is outside session scope.",
            status_code=403,
        )

    endpoint = await asyncio.to_thread(deps.endpoint_repo.get_by_id, event.endpoint_id)
    attempts_raw = await asyncio.to_thread(deps.event_repo.list_attempts, event.id)

    text_preview = redact_payload_for_text_view(
        event.raw_body,
        endpoint.redact_json_paths,
        max_chars=32_768,
    )
    is_binary = text_preview is None
    if is_binary:
        payload_display = event.raw_body[:512].hex()
    else:
        assert text_preview is not None
        try:
            parsed_json = json.loads(text_preview)
            payload_display = json.dumps(parsed_json, indent=2, ensure_ascii=False)
        except json.JSONDecodeError:
            payload_display = text_preview

    formatted_attempts: list[dict[str, Any]] = []
    for att in attempts_raw:
        resp_preview: str | None = None
        if att.response_body_excerpt is not None:
            att_text = redact_payload_for_text_view(att.response_body_excerpt, max_chars=4096)
            resp_preview = (
                att_text if att_text is not None else att.response_body_excerpt[:256].hex()
            )
        formatted_attempts.append(
            {
                "attempt_number": att.attempt_number,
                "attempt_kind": att.attempt_kind,
                "destination_url": att.destination_url,
                "outcome": att.outcome,
                "response_status": att.response_status,
                "duration_ms": att.duration_ms,
                "error_detail": att.error_detail,
                "response_preview": resp_preview,
            }
        )

    return _render_html(
        deps,
        "event_detail.html",
        {
            "nav": "events",
            "event": event,
            "endpoint": endpoint,
            "received_iso": _format_utc_ms(event.received_at_ms),
            "is_binary": is_binary,
            "payload_display": payload_display,
            "attempts": formatted_attempts,
            "flash_error": flash_error or _sanitize_flash_query(request.query_params.get("error")),
            "flash_notice": flash_notice
            or _sanitize_flash_query(request.query_params.get("notice")),
        },
        session=session,
        status_code=status_code,
    )


async def handle_ui_event_raw(request: Request, *, deps: UIDependencies) -> Response:
    """Download raw payload bytes as attachment with nosniff + CSP (INV-11)."""
    session = await _get_authenticated_session(request, deps)
    if session is None:
        return _redirect_to_login(request)

    event_id = str(request.path_params.get("event_id", "")).strip()
    try:
        event = await asyncio.to_thread(deps.event_repo.get_by_id, event_id)
    except NotFoundError:
        resp = Response("Event not found", status_code=404, media_type="text/plain")
        return apply_ui_security_headers(resp)

    if not session.can_access_endpoint(event.endpoint_id):
        resp = Response("Forbidden", status_code=403, media_type="text/plain")
        return apply_ui_security_headers(resp)

    resp = Response(
        content=event.raw_body,
        status_code=200,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{event.id}.bin"'},
    )
    return apply_ui_security_headers(resp)


async def handle_ui_event_replay(request: Request, *, deps: UIDependencies) -> Response:
    """Execute guarded UI event replay to localhost or confirmed production (INV-06, T-12)."""
    session, form, err = await _require_post_session_and_csrf(request, deps)
    if err is not None or session is None or form is None:
        return err or _redirect_to_login(request)

    event_id = str(request.path_params.get("event_id", "")).strip()
    try:
        event = await asyncio.to_thread(deps.event_repo.get_by_id, event_id)
    except NotFoundError:
        return await handle_ui_overview(
            request,
            deps=deps,
            flash_error=f"Event {event_id!r} not found.",
            status_code=404,
        )

    if not session.can_access_endpoint(event.endpoint_id):
        return await handle_ui_overview(
            request,
            deps=deps,
            flash_error="Event endpoint is outside session scope.",
            status_code=403,
        )

    destination = form.get("destination", "").strip()
    ep_meta = await asyncio.to_thread(deps.endpoint_repo.get_by_id, event.endpoint_id)
    bundle = await asyncio.to_thread(deps.endpoint_repo.get_with_secrets_by_slug, ep_meta.slug)

    if destination == "production":
        if form.get("confirm_production") != "true":
            return await handle_ui_event_detail(
                request,
                deps=deps,
                flash_error="Production replay requires checking the confirmation box (INV-06).",
                status_code=400,
            )
        if event.status in {"delivering", "delivering_sync"}:
            return await handle_ui_event_detail(
                request,
                deps=deps,
                flash_error="Event is currently in-flight to production.",
                status_code=409,
            )
        dest_url = bundle.endpoint.target_url
        is_prod = True
        audit_action = "ui.event_replay_production"
    elif destination == "custom_local":
        raw_local = form.get("custom_url", "").strip()
        try:
            dest_url = validate_loopback_only_url(raw_local)
        except SSRFBlockedError as exc:
            return await handle_ui_event_detail(
                request,
                deps=deps,
                flash_error=str(exc),
                status_code=400,
            )
        is_prod = False
        audit_action = "ui.event_replay_local"
    else:
        return await handle_ui_event_detail(
            request,
            deps=deps,
            flash_error="Invalid replay destination.",
            status_code=400,
        )

    att, _http_res = await deps.delivery_worker.execute_delivery(
        event=event,
        bundle=bundle,
        destination_url=dest_url,
        is_production_target=is_prod,
        attempt_kind="manual_replay",
    )
    await asyncio.to_thread(
        lambda: deps.audit_repo.append(
            actor=session.actor,
            action=audit_action,
            target_type="event",
            target_id=event.id,
            detail={
                "destination": destination,
                "destination_url": dest_url,
                "outcome": att.outcome,
                "response_status": att.response_status,
            },
            client_ip=extract_client_ip(request),
        )
    )
    msg = (
        f"Replay ({destination}) finished: outcome={att.outcome}, "
        f"HTTP={att.response_status if att.response_status is not None else 'n/a'}"
    )
    return _redirect_ui(f"/ui/events/{event.id}?notice={quote(msg)}")
