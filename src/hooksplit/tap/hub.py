"""Authenticated outbound WebSocket live tap hub (/api/v1/tap/stream) (INV-05, INV-09, INV-12)."""

from __future__ import annotations

import asyncio
import base64
import collections
import contextlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from starlette.websockets import WebSocket, WebSocketDisconnect

from hooksplit.api.auth import AuthPrincipal
from hooksplit.config import AppConfig
from hooksplit.crypto import constant_time_equal, generate_id
from hooksplit.exceptions import ConfigError
from hooksplit.storage import (
    ApiTokenRepository,
    EndpointRecord,
    EndpointRepository,
    redact_headers,
)
from hooksplit.tap.filters import TapFilterSpec

DEFAULT_TAP_QUEUE_SIZE = 256
DEFAULT_MAX_TAP_CLIENTS = 32
_MAX_WS_INBOUND_BYTES = 32_768

WS_CLOSE_PROTOCOL_ERROR = 4400
WS_CLOSE_AUTH_REQUIRED = 4401
WS_CLOSE_FORBIDDEN = 4403
WS_CLOSE_NOT_FOUND = 4404
WS_CLOSE_TOO_MANY_CLIENTS = 4429


@dataclass(frozen=True, slots=True)
class TapEventEnvelope:
    """Read-only snapshot of an ingested webhook published to active tap subscribers."""

    event_id: str
    endpoint_id: str
    endpoint_slug: str
    provider: str
    provider_event_id: str | None
    provider_event_type: str | None
    http_method: str
    query_string: str
    headers: tuple[tuple[str, str], ...]
    raw_body: bytes
    signature_valid: int
    received_at_ms: int
    redact_header_names: tuple[str, ...] = ()

    def to_wire_frame(self) -> dict[str, Any]:
        safe_headers = redact_headers(self.headers, self.redact_header_names)
        return {
            "type": "event",
            "event_id": self.event_id,
            "endpoint_slug": self.endpoint_slug,
            "provider": self.provider,
            "provider_event_id": self.provider_event_id,
            "provider_event_type": self.provider_event_type,
            "http_method": self.http_method,
            "query_string": self.query_string,
            "headers": [[k, v] for k, v in safe_headers],
            "raw_body_b64": base64.b64encode(self.raw_body).decode("ascii"),
            "signature_valid": self.signature_valid,
            "received_at_ms": self.received_at_ms,
        }


@dataclass(slots=True)
class TapSubscriber:
    """Per-connection bounded ring-buffer subscriber (INV-12, T-20)."""

    subscriber_id: str
    principal: AuthPrincipal
    filter_spec: TapFilterSpec
    max_queue_size: int = DEFAULT_TAP_QUEUE_SIZE
    on_drop: Callable[[], None] | None = None
    _buffer: collections.deque[dict[str, Any]] = field(init=False)
    _wake: asyncio.Event = field(init=False)
    total_enqueued: int = 0
    total_dropped: int = 0
    _unreported_drops: int = 0
    local_results_received: int = 0
    last_local_status: int | None = None

    def __post_init__(self) -> None:
        self._buffer = collections.deque()
        self._wake = asyncio.Event()

    def push_frame(self, frame: dict[str, Any]) -> bool:
        """Append frame to bounded buffer, evicting oldest event frame if full (INV-12)."""
        dropped = False
        if len(self._buffer) >= self.max_queue_size:
            self._buffer.popleft()
            self.total_dropped += 1
            self._unreported_drops += 1
            if self.on_drop is not None:
                self.on_drop()
            dropped = True
        self._buffer.append(frame)
        self.total_enqueued += 1
        self._wake.set()
        return not dropped

    async def next_frame(self) -> dict[str, Any]:
        while True:
            if self._unreported_drops > 0:
                drop_delta = self._unreported_drops
                self._unreported_drops = 0
                return {
                    "type": "warning",
                    "code": "slow_consumer_frames_dropped",
                    "dropped_count": drop_delta,
                    "total_dropped": self.total_dropped,
                }
            if self._buffer:
                return self._buffer.popleft()
            self._wake.clear()
            if self._buffer or self._unreported_drops > 0:
                continue
            await self._wake.wait()


class TapHub:
    """In-memory pub/sub hub isolating local WebSocket taps from production delivery (INV-05)."""

    def __init__(
        self,
        *,
        max_clients: int = DEFAULT_MAX_TAP_CLIENTS,
        max_queue_size: int = DEFAULT_TAP_QUEUE_SIZE,
    ) -> None:
        self._max_clients = max(1, max_clients)
        self._max_queue_size = max(1, max_queue_size)
        self._subscribers: dict[str, TapSubscriber] = {}
        self._total_dropped_frames: int = 0

    @property
    def active_subscriber_count(self) -> int:
        return len(self._subscribers)

    @property
    def total_dropped_frames(self) -> int:
        return self._total_dropped_frames

    @property
    def subscribers_snapshot(self) -> tuple[TapSubscriber, ...]:
        return tuple(self._subscribers.values())

    def _record_dropped_frame(self) -> None:
        self._total_dropped_frames += 1

    def register(
        self,
        *,
        principal: AuthPrincipal,
        filter_spec: TapFilterSpec,
    ) -> TapSubscriber | None:
        if len(self._subscribers) >= self._max_clients:
            return None
        sub = TapSubscriber(
            subscriber_id=generate_id("tap"),
            principal=principal,
            filter_spec=filter_spec,
            max_queue_size=self._max_queue_size,
            on_drop=self._record_dropped_frame,
        )
        self._subscribers[sub.subscriber_id] = sub
        return sub

    def unregister(self, subscriber_id: str) -> None:
        self._subscribers.pop(subscriber_id, None)

    def publish(self, envelope: TapEventEnvelope) -> int:
        """Non-blocking fan-out of an ingested event to matching authorized subscribers."""
        if not self._subscribers:
            return 0

        wire_frame: dict[str, Any] | None = None
        matched_count = 0
        for sub in tuple(self._subscribers.values()):
            if not sub.principal.can_access_endpoint(envelope.endpoint_id):
                continue
            if not sub.filter_spec.matches(
                endpoint_slug=envelope.endpoint_slug,
                headers=envelope.headers,
                raw_body=envelope.raw_body,
            ):
                continue
            if wire_frame is None:
                wire_frame = envelope.to_wire_frame()
            sub.push_frame(wire_frame)
            matched_count += 1
        return matched_count


async def _authenticate_ws_bearer_only(
    websocket: WebSocket,
    *,
    config: AppConfig,
    token_repo: ApiTokenRepository,
) -> tuple[AuthPrincipal | None, int, str]:
    """Authenticate strictly via Authorization: Bearer header (blocks CSWSH cookies, T-20)."""
    # T-20: Explicitly reject query-string tokens and ignore ambient Cookie headers.
    if "token" in websocket.query_params or "access_token" in websocket.query_params:
        return (
            None,
            WS_CLOSE_AUTH_REQUIRED,
            "Query-string tokens are forbidden; use Authorization: Bearer header",
        )

    auth_headers = websocket.headers.getlist("authorization")
    if len(auth_headers) > 1:
        return (
            None,
            WS_CLOSE_AUTH_REQUIRED,
            "Multiple Authorization headers are not permitted",
        )
    auth_header = auth_headers[0] if auth_headers else None
    if not auth_header:
        return (
            None,
            WS_CLOSE_AUTH_REQUIRED,
            "Missing Authorization: Bearer <token> header",
        )

    scheme, sep, raw_token = auth_header.strip().partition(" ")
    if not sep or scheme.lower() != "bearer" or not raw_token.strip():
        return (
            None,
            WS_CLOSE_AUTH_REQUIRED,
            "Malformed Authorization header; expected Bearer <token>",
        )

    candidate = raw_token.strip()
    principal: AuthPrincipal | None = None

    if config.admin_token is not None and constant_time_equal(candidate, config.admin_token):
        principal = AuthPrincipal(
            actor="bootstrap_admin",
            role="admin",
            scoped_endpoint_ids=None,
        )
    else:
        record = await asyncio.to_thread(token_repo.authenticate, candidate)
        if record is not None:
            principal = AuthPrincipal(
                actor=record.id,
                role=record.role,
                scoped_endpoint_ids=record.scoped_endpoint_ids,
            )

    if principal is None:
        return None, WS_CLOSE_AUTH_REQUIRED, "Invalid, expired, or revoked Bearer token"

    if principal.role not in {"admin", "operator", "tap"}:
        return (
            None,
            WS_CLOSE_FORBIDDEN,
            f"Role {principal.role!r} is not authorized for live WebSocket tap",
        )

    return principal, 0, ""


def _validate_filter_endpoint_scope(
    filter_spec: TapFilterSpec,
    *,
    principal: AuthPrincipal,
    all_endpoints: list[EndpointRecord],
) -> tuple[int, str] | None:
    """Verify every requested endpoint slug exists and lies within principal's RBAC scope."""
    if not filter_spec.endpoint_slugs:
        return None

    by_slug = {ep.slug: ep for ep in all_endpoints}
    for slug in filter_spec.endpoint_slugs:
        ep = by_slug.get(slug)
        if principal.scoped_endpoint_ids is not None:
            # Uniform 4403 prevents scoped tokens from enumerating out-of-scope endpoint slugs.
            if ep is None or not principal.can_access_endpoint(ep.id):
                return WS_CLOSE_FORBIDDEN, f"Endpoint {slug!r} is outside token scope"
        elif ep is None:
            return WS_CLOSE_NOT_FOUND, f"Endpoint {slug!r} not found"
    return None


async def handle_tap_websocket(
    websocket: WebSocket,
    *,
    config: AppConfig,
    tap_hub: TapHub,
    endpoint_repo: EndpointRepository,
    token_repo: ApiTokenRepository,
) -> None:
    """Handle WSS /api/v1/tap/stream subscriptions."""
    principal, err_code, err_reason = await _authenticate_ws_bearer_only(
        websocket,
        config=config,
        token_repo=token_repo,
    )
    await websocket.accept()
    if principal is None:
        await websocket.close(code=err_code, reason=err_reason[:120])
        return

    raw_ep_param = websocket.query_params.get("endpoints", "").strip()
    initial_slugs = [s for s in raw_ep_param.split(",") if s.strip()] if raw_ep_param else []
    try:
        initial_filter = TapFilterSpec.from_wire(endpoints=initial_slugs)
    except ConfigError as exc:
        await websocket.close(code=WS_CLOSE_PROTOCOL_ERROR, reason=str(exc)[:120])
        return

    all_endpoints = await asyncio.to_thread(endpoint_repo.list_all)
    scope_err = _validate_filter_endpoint_scope(
        initial_filter,
        principal=principal,
        all_endpoints=all_endpoints,
    )
    if scope_err is not None:
        await websocket.close(code=scope_err[0], reason=scope_err[1][:120])
        return

    subscriber = tap_hub.register(principal=principal, filter_spec=initial_filter)
    if subscriber is None:
        await websocket.close(
            code=WS_CLOSE_TOO_MANY_CLIENTS,
            reason="Maximum concurrent tap subscribers reached",
        )
        return

    try:
        await websocket.send_json(
            {
                "type": "ready",
                "subscriber_id": subscriber.subscriber_id,
                "filters": subscriber.filter_spec.to_wire_summary(),
            }
        )

        sender_task = asyncio.create_task(
            _ws_sender_loop(websocket, subscriber),
            name=f"tap-send-{subscriber.subscriber_id}",
        )
        receiver_task = asyncio.create_task(
            _ws_receiver_loop(
                websocket,
                subscriber=subscriber,
                endpoint_repo=endpoint_repo,
            ),
            name=f"tap-recv-{subscriber.subscriber_id}",
        )
        done, pending = await asyncio.wait(
            {sender_task, receiver_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        for task in done:
            with contextlib.suppress(WebSocketDisconnect, asyncio.CancelledError):
                await task
    finally:
        tap_hub.unregister(subscriber.subscriber_id)


async def _ws_sender_loop(websocket: WebSocket, subscriber: TapSubscriber) -> None:
    while True:
        frame = await subscriber.next_frame()
        await websocket.send_json(frame)


async def _ws_receiver_loop(
    websocket: WebSocket,
    *,
    subscriber: TapSubscriber,
    endpoint_repo: EndpointRepository,
) -> None:
    while True:
        raw_text = await websocket.receive_text()
        if len(raw_text.encode("utf-8")) > _MAX_WS_INBOUND_BYTES:
            await websocket.close(
                code=WS_CLOSE_PROTOCOL_ERROR,
                reason="Inbound tap control frame exceeds 32 KiB",
            )
            return

        try:
            msg = json.loads(raw_text)
        except json.JSONDecodeError:
            await websocket.close(
                code=WS_CLOSE_PROTOCOL_ERROR,
                reason="Tap control frame must be valid JSON",
            )
            return

        if not isinstance(msg, dict):
            await websocket.close(
                code=WS_CLOSE_PROTOCOL_ERROR,
                reason="Tap control frame must be a JSON object",
            )
            return

        msg_type = msg.get("type")
        if msg_type == "subscribe":
            raw_eps = msg.get("endpoints")
            raw_hdrs = msg.get("header_filters")
            raw_paths = msg.get("json_path_equals")
            if raw_eps is not None and not isinstance(raw_eps, list):
                await websocket.close(
                    code=WS_CLOSE_PROTOCOL_ERROR,
                    reason="'endpoints' must be a list of slugs",
                )
                return
            if raw_hdrs is not None and not isinstance(raw_hdrs, dict):
                await websocket.close(
                    code=WS_CLOSE_PROTOCOL_ERROR,
                    reason="'header_filters' must be an object",
                )
                return
            if raw_paths is not None and not isinstance(raw_paths, dict):
                await websocket.close(
                    code=WS_CLOSE_PROTOCOL_ERROR,
                    reason="'json_path_equals' must be an object",
                )
                return

            try:
                new_spec = TapFilterSpec.from_wire(
                    endpoints=raw_eps,
                    header_filters=raw_hdrs,
                    json_path_equals=raw_paths,
                )
            except ConfigError as exc:
                await websocket.close(code=WS_CLOSE_PROTOCOL_ERROR, reason=str(exc)[:120])
                return

            all_eps = await asyncio.to_thread(endpoint_repo.list_all)
            scope_err = _validate_filter_endpoint_scope(
                new_spec,
                principal=subscriber.principal,
                all_endpoints=all_eps,
            )
            if scope_err is not None:
                await websocket.close(code=scope_err[0], reason=scope_err[1][:120])
                return

            subscriber.filter_spec = new_spec
            subscriber.push_frame(
                {
                    "type": "subscribed",
                    "filters": new_spec.to_wire_summary(),
                }
            )
        elif msg_type == "local_result":
            # INV-05: Informational telemetry only; NEVER mutates SQLite event status.
            subscriber.local_results_received += 1
            local_st = msg.get("local_status")
            if isinstance(local_st, int) and not isinstance(local_st, bool):
                subscriber.last_local_status = local_st
        elif msg_type == "ping":
            subscriber.push_frame({"type": "pong"})
        else:
            await websocket.close(
                code=WS_CLOSE_PROTOCOL_ERROR,
                reason=f"Unsupported tap frame type: {msg_type!r}"[:120],
            )
            return
