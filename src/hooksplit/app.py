"""Starlette ASGI application factory and runtime container."""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import BaseRoute, Route, WebSocketRoute
from starlette.websockets import WebSocket

from hooksplit.api import (
    handle_endpoint_item,
    handle_endpoint_replay_dlq,
    handle_endpoints_collection,
    handle_event_detail,
    handle_event_raw,
    handle_event_replay,
    handle_events_list,
    handle_healthz,
    handle_metrics,
    handle_readyz,
    handle_token_revoke,
    handle_tokens_collection,
    json_error,
)
from hooksplit.config import AppConfig
from hooksplit.crypto import PasswordHasher, SecretBox, resolve_or_create_dev_secret_box
from hooksplit.engine import (
    DEFAULT_FAILURE_THRESHOLD,
    DEFAULT_OPEN_COOLDOWN_MS,
    DeliveryWorker,
    EndpointRateLimiter,
    RetentionWorker,
    handle_webhook_ingest,
)
from hooksplit.network import PrivateTargetPolicy, SafeDeliveryClient
from hooksplit.storage import (
    ApiTokenRepository,
    AuditLogRepository,
    EndpointRepository,
    EventRepository,
    SQLiteEngine,
)
from hooksplit.tap import TapHub, handle_tap_websocket
from hooksplit.ui import (
    LoginRateLimiter,
    SessionManager,
    UIDependencies,
    apply_ui_security_headers,
    create_jinja_env,
    handle_ui_endpoint_create,
    handle_ui_endpoint_new,
    handle_ui_endpoint_replay_dlq,
    handle_ui_endpoint_toggle,
    handle_ui_event_detail,
    handle_ui_event_raw,
    handle_ui_event_replay,
    handle_ui_events,
    handle_ui_login,
    handle_ui_logout,
    handle_ui_overview,
    handle_ui_static,
)


@dataclass(slots=True)
class RuntimeContainer:
    """Shared application services bound to the Starlette lifespan."""

    config: AppConfig
    sqlite_engine: SQLiteEngine
    secret_box: SecretBox
    endpoint_repo: EndpointRepository
    event_repo: EventRepository
    token_repo: ApiTokenRepository
    audit_repo: AuditLogRepository
    rate_limiter: EndpointRateLimiter
    delivery_client: SafeDeliveryClient
    delivery_worker: DeliveryWorker
    retention_worker: RetentionWorker
    tap_hub: TapHub
    ui_deps: UIDependencies
    started_at_monotonic: float
    clock_epoch: Callable[[], int]
    clock_ms: Callable[[], int]


def create_app(
    config: AppConfig,
    *,
    sqlite_engine: SQLiteEngine | None = None,
    secret_box: SecretBox | None = None,
    rate_limiter: EndpointRateLimiter | None = None,
    delivery_client: SafeDeliveryClient | None = None,
    tap_hub: TapHub | None = None,
    login_limiter: LoginRateLimiter | None = None,
    start_background_workers: bool = True,
    failure_threshold: int = DEFAULT_FAILURE_THRESHOLD,
    circuit_cooldown_ms: int = DEFAULT_OPEN_COOLDOWN_MS,
    clock_epoch: Callable[[], int] = lambda: int(time.time()),
    clock_ms: Callable[[], int] | None = None,
) -> Starlette:
    """Construct the HookSplit ASGI application with fail-closed validation (INV-10)."""
    config.validate_for_server()

    owns_engine = sqlite_engine is None
    owns_delivery_client = delivery_client is None
    resolved_clock_ms = clock_ms if clock_ms is not None else (lambda: clock_epoch() * 1000)
    runtime_holder: dict[str, RuntimeContainer] = {}

    @asynccontextmanager
    async def _lifespan(app: Starlette) -> AsyncIterator[None]:
        resolved_box = (
            secret_box
            if secret_box is not None
            else resolve_or_create_dev_secret_box(
                configured_key=config.secret_key,
                db_path=config.db_path,
                is_loopback=config.is_loopback,
            )
        )
        engine = (
            sqlite_engine
            if sqlite_engine is not None
            else SQLiteEngine(config.db_path, synchronous=config.sqlite_synchronous)
        )
        if owns_engine:
            engine.migrate()

        policy = PrivateTargetPolicy.from_entries(config.allow_private_targets)
        client = (
            delivery_client if delivery_client is not None else SafeDeliveryClient(policy=policy)
        )

        ep_repo = EndpointRepository(engine, resolved_box)
        ev_repo = EventRepository(engine)
        tok_repo = ApiTokenRepository(engine)
        aud_repo = AuditLogRepository(engine)

        d_worker = DeliveryWorker(
            endpoint_repo=ep_repo,
            event_repo=ev_repo,
            delivery_client=client,
            failure_threshold=failure_threshold,
            circuit_cooldown_ms=circuit_cooldown_ms,
            clock_ms=resolved_clock_ms,
        )
        r_worker = RetentionWorker(
            event_repo=ev_repo,
            retention_days=config.retention_days,
            dlq_retention_days=config.dlq_retention_days,
            clock_ms=resolved_clock_ms,
        )
        resolved_tap = tap_hub if tap_hub is not None else TapHub()
        ui_dependencies = UIDependencies(
            config=config,
            jinja_env=create_jinja_env(),
            session_manager=SessionManager(resolved_box, clock_epoch=clock_epoch),
            login_limiter=(login_limiter if login_limiter is not None else LoginRateLimiter()),
            password_hasher=PasswordHasher(),
            sqlite_engine=engine,
            endpoint_repo=ep_repo,
            event_repo=ev_repo,
            token_repo=tok_repo,
            audit_repo=aud_repo,
            delivery_worker=d_worker,
            tap_hub=resolved_tap,
            clock_ms=resolved_clock_ms,
        )

        container = RuntimeContainer(
            config=config,
            sqlite_engine=engine,
            secret_box=resolved_box,
            endpoint_repo=ep_repo,
            event_repo=ev_repo,
            token_repo=tok_repo,
            audit_repo=aud_repo,
            rate_limiter=rate_limiter if rate_limiter is not None else EndpointRateLimiter(),
            delivery_client=client,
            delivery_worker=d_worker,
            retention_worker=r_worker,
            tap_hub=resolved_tap,
            ui_deps=ui_dependencies,
            started_at_monotonic=time.monotonic(),
            clock_epoch=clock_epoch,
            clock_ms=resolved_clock_ms,
        )
        runtime_holder["container"] = container
        app.state.container = container

        if start_background_workers:
            d_worker.start()
            r_worker.start()
        try:
            yield
        finally:
            await r_worker.stop()
            await d_worker.stop()
            if owns_delivery_client:
                await client.aclose()
            runtime_holder.clear()
            if owns_engine:
                engine.close()

    def _ctx() -> RuntimeContainer:
        return runtime_holder["container"]

    async def _ingest_route(request: Request) -> Response:
        c = _ctx()
        return await handle_webhook_ingest(
            request,
            config=c.config,
            endpoint_repo=c.endpoint_repo,
            event_repo=c.event_repo,
            rate_limiter=c.rate_limiter,
            delivery_worker=c.delivery_worker,
            tap_hub=c.tap_hub,
            clock_epoch=c.clock_epoch,
            clock_ms=c.clock_ms,
        )

    async def _endpoints_collection_route(request: Request) -> Response:
        c = _ctx()
        return await handle_endpoints_collection(
            request,
            config=c.config,
            sqlite_engine=c.sqlite_engine,
            endpoint_repo=c.endpoint_repo,
            token_repo=c.token_repo,
            audit_repo=c.audit_repo,
        )

    async def _endpoint_item_route(request: Request) -> Response:
        c = _ctx()
        return await handle_endpoint_item(
            request,
            config=c.config,
            sqlite_engine=c.sqlite_engine,
            endpoint_repo=c.endpoint_repo,
            token_repo=c.token_repo,
            audit_repo=c.audit_repo,
        )

    async def _endpoint_replay_dlq_route(request: Request) -> Response:
        c = _ctx()
        return await handle_endpoint_replay_dlq(
            request,
            config=c.config,
            endpoint_repo=c.endpoint_repo,
            event_repo=c.event_repo,
            token_repo=c.token_repo,
            audit_repo=c.audit_repo,
            delivery_worker=c.delivery_worker,
            clock_ms=c.clock_ms,
        )

    async def _events_list_route(request: Request) -> Response:
        c = _ctx()
        return await handle_events_list(
            request,
            config=c.config,
            endpoint_repo=c.endpoint_repo,
            event_repo=c.event_repo,
            token_repo=c.token_repo,
        )

    async def _event_detail_route(request: Request) -> Response:
        c = _ctx()
        return await handle_event_detail(
            request,
            config=c.config,
            endpoint_repo=c.endpoint_repo,
            event_repo=c.event_repo,
            token_repo=c.token_repo,
        )

    async def _event_raw_route(request: Request) -> Response:
        c = _ctx()
        return await handle_event_raw(
            request,
            config=c.config,
            event_repo=c.event_repo,
            token_repo=c.token_repo,
        )

    async def _event_replay_route(request: Request) -> Response:
        c = _ctx()
        return await handle_event_replay(
            request,
            config=c.config,
            endpoint_repo=c.endpoint_repo,
            event_repo=c.event_repo,
            token_repo=c.token_repo,
            audit_repo=c.audit_repo,
            delivery_worker=c.delivery_worker,
        )

    async def _tokens_collection_route(request: Request) -> Response:
        c = _ctx()
        return await handle_tokens_collection(
            request,
            config=c.config,
            sqlite_engine=c.sqlite_engine,
            token_repo=c.token_repo,
            audit_repo=c.audit_repo,
        )

    async def _token_revoke_route(request: Request) -> Response:
        c = _ctx()
        return await handle_token_revoke(
            request,
            config=c.config,
            token_repo=c.token_repo,
            audit_repo=c.audit_repo,
        )

    async def _readyz_route(request: Request) -> Response:
        return await handle_readyz(request, sqlite_engine=_ctx().sqlite_engine)

    async def _metrics_route(request: Request) -> Response:
        c = _ctx()
        return await handle_metrics(
            request,
            config=c.config,
            sqlite_engine=c.sqlite_engine,
            token_repo=c.token_repo,
            tap_hub=c.tap_hub,
            started_at_monotonic=c.started_at_monotonic,
        )

    async def _tap_ws_route(websocket: WebSocket) -> None:
        c = _ctx()
        await handle_tap_websocket(
            websocket,
            config=c.config,
            tap_hub=c.tap_hub,
            endpoint_repo=c.endpoint_repo,
            token_repo=c.token_repo,
        )

    async def _ui_login_route(request: Request) -> Response:
        return await handle_ui_login(request, deps=_ctx().ui_deps)

    async def _ui_logout_route(request: Request) -> Response:
        return await handle_ui_logout(request, deps=_ctx().ui_deps)

    async def _ui_overview_route(request: Request) -> Response:
        return await handle_ui_overview(request, deps=_ctx().ui_deps)

    async def _ui_endpoint_new_route(request: Request) -> Response:
        return await handle_ui_endpoint_new(request, deps=_ctx().ui_deps)

    async def _ui_endpoint_create_route(request: Request) -> Response:
        return await handle_ui_endpoint_create(request, deps=_ctx().ui_deps)

    async def _ui_endpoint_toggle_route(request: Request) -> Response:
        return await handle_ui_endpoint_toggle(request, deps=_ctx().ui_deps)

    async def _ui_endpoint_replay_dlq_route(request: Request) -> Response:
        return await handle_ui_endpoint_replay_dlq(request, deps=_ctx().ui_deps)

    async def _ui_events_route(request: Request) -> Response:
        return await handle_ui_events(request, deps=_ctx().ui_deps)

    async def _ui_event_detail_route(request: Request) -> Response:
        return await handle_ui_event_detail(request, deps=_ctx().ui_deps)

    async def _ui_event_raw_route(request: Request) -> Response:
        return await handle_ui_event_raw(request, deps=_ctx().ui_deps)

    async def _ui_event_replay_route(request: Request) -> Response:
        return await handle_ui_event_replay(request, deps=_ctx().ui_deps)

    async def _not_found(request: Request, _exc: Exception) -> Response:
        resp = json_error(404, "not_found", "Requested route does not exist")
        if request.url.path.startswith("/ui"):
            return apply_ui_security_headers(resp)
        return resp

    async def _method_not_allowed(request: Request, _exc: Exception) -> Response:
        resp = json_error(405, "method_not_allowed", "HTTP method not allowed for this route")
        if request.url.path.startswith("/ui"):
            return apply_ui_security_headers(resp)
        return resp

    routes: list[BaseRoute] = [
        Route("/healthz", handle_healthz, methods=["GET"]),
        Route("/readyz", _readyz_route, methods=["GET"]),
        Route("/metrics", _metrics_route, methods=["GET"]),
        Route(
            "/in/{slug:str}",
            _ingest_route,
            methods=["GET", "POST", "PUT", "PATCH"],
        ),
        Route(
            "/api/v1/endpoints",
            _endpoints_collection_route,
            methods=["GET", "POST"],
        ),
        Route(
            "/api/v1/endpoints/{slug:str}",
            _endpoint_item_route,
            methods=["GET", "PATCH", "DELETE"],
        ),
        Route(
            "/api/v1/endpoints/{slug:str}/replay-dlq",
            _endpoint_replay_dlq_route,
            methods=["POST"],
        ),
        Route(
            "/api/v1/events",
            _events_list_route,
            methods=["GET"],
        ),
        Route(
            "/api/v1/events/{event_id:str}",
            _event_detail_route,
            methods=["GET"],
        ),
        Route(
            "/api/v1/events/{event_id:str}/raw",
            _event_raw_route,
            methods=["GET"],
        ),
        Route(
            "/api/v1/events/{event_id:str}/replay",
            _event_replay_route,
            methods=["POST"],
        ),
        Route(
            "/api/v1/tokens",
            _tokens_collection_route,
            methods=["GET", "POST"],
        ),
        Route(
            "/api/v1/tokens/{token_id:str}",
            _token_revoke_route,
            methods=["DELETE"],
        ),
        WebSocketRoute(
            "/api/v1/tap/stream",
            _tap_ws_route,
        ),
        Route("/ui/static/{filename:path}", handle_ui_static, methods=["GET"]),
        Route("/ui/login", _ui_login_route, methods=["GET", "POST"]),
        Route("/ui/logout", _ui_logout_route, methods=["POST"]),
        Route("/ui", _ui_overview_route, methods=["GET"]),
        Route("/ui/", _ui_overview_route, methods=["GET"]),
        Route("/ui/endpoints/new", _ui_endpoint_new_route, methods=["GET"]),
        Route("/ui/endpoints", _ui_endpoint_create_route, methods=["POST"]),
        Route("/ui/endpoints/{slug:str}/toggle", _ui_endpoint_toggle_route, methods=["POST"]),
        Route(
            "/ui/endpoints/{slug:str}/replay-dlq",
            _ui_endpoint_replay_dlq_route,
            methods=["POST"],
        ),
        Route("/ui/events", _ui_events_route, methods=["GET"]),
        Route("/ui/events/{event_id:str}", _ui_event_detail_route, methods=["GET"]),
        Route("/ui/events/{event_id:str}/raw", _ui_event_raw_route, methods=["GET"]),
        Route("/ui/events/{event_id:str}/replay", _ui_event_replay_route, methods=["POST"]),
    ]

    return Starlette(
        debug=False,
        routes=routes,
        lifespan=_lifespan,
        exception_handlers={
            404: _not_found,
            405: _method_not_allowed,
        },
    )
