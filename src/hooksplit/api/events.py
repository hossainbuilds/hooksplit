"""Events search, inspection, raw download, and guarded replay REST APIs (INV-06, INV-09)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from typing import Any, cast

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from hooksplit.api.auth import authenticate_bearer, extract_client_ip
from hooksplit.api.errors import (
    AdminPayloadError,
    json_error,
    json_response,
    read_bounded_json_object,
)
from hooksplit.config import AppConfig
from hooksplit.engine.worker import DeliveryWorker
from hooksplit.exceptions import NotFoundError, SSRFBlockedError
from hooksplit.network import validate_loopback_only_url
from hooksplit.storage import (
    ApiTokenRepository,
    AuditLogRepository,
    DeliveryAttemptRecord,
    EndpointRepository,
    EventRecord,
    EventRepository,
    EventStatus,
    redact_payload_for_text_view,
)

_VALID_EVENT_STATUSES: frozenset[str] = frozenset(
    {
        "queued",
        "delivering",
        "delivering_sync",
        "retry_scheduled",
        "delivered",
        "dead_letter",
        "failed_sync",
        "rejected",
    }
)


def _serialize_event_summary(event: EventRecord, *, endpoint_slug: str) -> dict[str, Any]:
    return {
        "id": event.id,
        "endpoint_id": event.endpoint_id,
        "endpoint_slug": endpoint_slug,
        "provider": event.provider,
        "provider_event_id": event.provider_event_id,
        "provider_event_type": event.provider_event_type,
        "http_method": event.http_method,
        "body_size_bytes": event.body_size_bytes,
        "body_sha256": event.body_sha256,
        "signature_valid": event.signature_valid,
        "signature_error": event.signature_error,
        "status": event.status,
        "attempt_count": event.attempt_count,
        "next_attempt_at_ms": event.next_attempt_at_ms,
        "dead_letter_reason": event.dead_letter_reason,
        "last_error": event.last_error,
        "last_response_status": event.last_response_status,
        "received_at_ms": event.received_at_ms,
        "delivered_at_ms": event.delivered_at_ms,
        "updated_at_ms": event.updated_at_ms,
    }


def _serialize_attempt(attempt: DeliveryAttemptRecord) -> dict[str, Any]:
    body_preview: str | None = None
    body_is_binary = False
    if attempt.response_body_excerpt is not None:
        text = redact_payload_for_text_view(attempt.response_body_excerpt, max_chars=8192)
        if text is not None:
            body_preview = text
        else:
            body_is_binary = True
            body_preview = attempt.response_body_excerpt[:256].hex()

    return {
        "id": attempt.id,
        "event_id": attempt.event_id,
        "attempt_number": attempt.attempt_number,
        "attempt_kind": attempt.attempt_kind,
        "destination_url": attempt.destination_url,
        "is_production_target": attempt.is_production_target,
        "request_started_at_ms": attempt.request_started_at_ms,
        "duration_ms": attempt.duration_ms,
        "response_status": attempt.response_status,
        "response_headers": (
            [[k, v] for k, v in attempt.response_headers]
            if attempt.response_headers is not None
            else None
        ),
        "response_body_preview": body_preview,
        "response_body_is_binary": body_is_binary,
        "outcome": attempt.outcome,
        "error_detail": attempt.error_detail,
    }


def _parse_optional_query_int(raw: str | None, name: str) -> int | None:
    if raw is None or raw == "":
        return None
    try:
        return int(raw)
    except ValueError as exc:
        raise AdminPayloadError(400, "invalid_query_param", f"{name!r} must be an integer") from exc


def _parse_cursor(raw_cursor: str | None) -> tuple[int | None, str | None]:
    if not raw_cursor:
        return None, None
    ts_part, sep, id_part = raw_cursor.strip().partition(":")
    if not sep or not ts_part.isdigit() or not id_part:
        raise AdminPayloadError(
            400,
            "invalid_cursor",
            "Cursor must have '<received_at_ms>:<event_id>' format",
        )
    return int(ts_part), id_part


async def handle_events_list(
    request: Request,
    *,
    config: AppConfig,
    endpoint_repo: EndpointRepository,
    event_repo: EventRepository,
    token_repo: ApiTokenRepository,
) -> JSONResponse:
    principal, err = await authenticate_bearer(
        request,
        config=config,
        token_repo=token_repo,
        allowed_roles={"admin", "operator", "mcp_local"},
    )
    if err is not None or principal is None:
        return err or json_error(401, "authentication_required", "Unauthorized")

    qp = request.query_params
    try:
        limit = _parse_optional_query_int(qp.get("limit"), "limit") or 25
        limit = max(1, min(limit, 100))
        sig_valid = _parse_optional_query_int(qp.get("signature_valid"), "signature_valid")
        since_ms = _parse_optional_query_int(qp.get("since_ms"), "since_ms")
        until_ms = _parse_optional_query_int(qp.get("until_ms"), "until_ms")
        before_ms, before_id = _parse_cursor(qp.get("cursor"))
    except AdminPayloadError as exc:
        return json_error(exc.status_code, exc.code, exc.message)

    status_raw = qp.get("status")
    status_filter: EventStatus | None = None
    if status_raw:
        if status_raw not in _VALID_EVENT_STATUSES:
            return json_error(400, "invalid_status", f"Unknown event status {status_raw!r}")
        status_filter = cast(EventStatus, status_raw)

    all_endpoints = await asyncio.to_thread(endpoint_repo.list_all)
    slug_by_id = {ep.id: ep.slug for ep in all_endpoints}

    endpoint_id_filter: str | None = None
    endpoint_slug_param = qp.get("endpoint_slug")
    if endpoint_slug_param:
        try:
            target_ep = await asyncio.to_thread(
                endpoint_repo.get_by_slug, endpoint_slug_param.strip().lower()
            )
        except NotFoundError as exc:
            return json_error(404, "endpoint_not_found", str(exc))
        if not principal.can_access_endpoint(target_ep.id):
            return json_error(403, "insufficient_permissions", "Endpoint is outside token scope")
        endpoint_id_filter = target_ep.id

    events = await asyncio.to_thread(
        lambda: event_repo.search(
            endpoint_id=endpoint_id_filter,
            allowed_endpoint_ids=principal.scoped_endpoint_ids,
            status=status_filter,
            provider_event_id=qp.get("provider_event_id") or None,
            provider_event_type=qp.get("provider_event_type") or None,
            signature_valid=sig_valid,
            fts_query=qp.get("q") or None,
            since_ms=since_ms,
            until_ms=until_ms,
            before_received_ms=before_ms,
            before_id=before_id,
            limit=limit,
        )
    )

    next_cursor = f"{events[-1].received_at_ms}:{events[-1].id}" if len(events) == limit else None
    return json_response(
        {
            "events": [
                _serialize_event_summary(ev, endpoint_slug=slug_by_id.get(ev.endpoint_id, ""))
                for ev in events
            ],
            "next_cursor": next_cursor,
        }
    )


async def handle_event_detail(
    request: Request,
    *,
    config: AppConfig,
    endpoint_repo: EndpointRepository,
    event_repo: EventRepository,
    token_repo: ApiTokenRepository,
) -> JSONResponse:
    principal, err = await authenticate_bearer(
        request,
        config=config,
        token_repo=token_repo,
        allowed_roles={"admin", "operator", "mcp_local"},
    )
    if err is not None or principal is None:
        return err or json_error(401, "authentication_required", "Unauthorized")

    event_id = str(request.path_params.get("event_id", "")).strip()
    try:
        event = await asyncio.to_thread(event_repo.get_by_id, event_id)
    except NotFoundError as exc:
        return json_error(404, "event_not_found", str(exc))

    if not principal.can_access_endpoint(event.endpoint_id):
        return json_error(403, "insufficient_permissions", "Event endpoint is outside token scope")

    endpoint = await asyncio.to_thread(endpoint_repo.get_by_id, event.endpoint_id)
    attempts = await asyncio.to_thread(event_repo.list_attempts, event.id)

    text_preview = redact_payload_for_text_view(
        event.raw_body,
        endpoint.redact_json_paths,
        max_chars=32_768,
    )
    is_binary = text_preview is None

    payload = _serialize_event_summary(event, endpoint_slug=endpoint.slug)
    payload["query_string"] = event.query_string
    payload["headers"] = [[k, v] for k, v in event.headers]
    payload["is_binary"] = is_binary
    payload["payload_preview"] = event.raw_body[:256].hex() if is_binary else text_preview
    payload["delivery_attempts"] = [_serialize_attempt(a) for a in attempts]
    return json_response(payload)


async def handle_event_raw(
    request: Request,
    *,
    config: AppConfig,
    event_repo: EventRepository,
    token_repo: ApiTokenRepository,
) -> Response:
    # Restricted to admin & operator roles so mcp_local receives only redacted views (INV-09).
    principal, err = await authenticate_bearer(
        request,
        config=config,
        token_repo=token_repo,
        allowed_roles={"admin", "operator"},
    )
    if err is not None or principal is None:
        return err or json_error(401, "authentication_required", "Unauthorized")

    event_id = str(request.path_params.get("event_id", "")).strip()
    try:
        event = await asyncio.to_thread(event_repo.get_by_id, event_id)
    except NotFoundError as exc:
        return json_error(404, "event_not_found", str(exc))

    if not principal.can_access_endpoint(event.endpoint_id):
        return json_error(403, "insufficient_permissions", "Event endpoint is outside token scope")

    return Response(
        content=event.raw_body,
        status_code=200,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{event.id}.bin"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


async def handle_event_replay(
    request: Request,
    *,
    config: AppConfig,
    endpoint_repo: EndpointRepository,
    event_repo: EventRepository,
    token_repo: ApiTokenRepository,
    audit_repo: AuditLogRepository,
    delivery_worker: DeliveryWorker,
) -> JSONResponse:
    principal, err = await authenticate_bearer(
        request,
        config=config,
        token_repo=token_repo,
        allowed_roles={"admin", "operator", "mcp_local"},
    )
    if err is not None or principal is None:
        return err or json_error(401, "authentication_required", "Unauthorized")

    event_id = str(request.path_params.get("event_id", "")).strip()
    try:
        event = await asyncio.to_thread(event_repo.get_by_id, event_id)
    except NotFoundError as exc:
        return json_error(404, "event_not_found", str(exc))

    if not principal.can_access_endpoint(event.endpoint_id):
        return json_error(403, "insufficient_permissions", "Event endpoint is outside token scope")

    try:
        body = await read_bounded_json_object(request)
    except AdminPayloadError as exc:
        return json_error(exc.status_code, exc.code, exc.message)

    dest_raw = body.get("destination")
    if dest_raw not in {"production", "custom_local"}:
        return json_error(
            400,
            "invalid_replay_destination",
            "'destination' must be 'production' or 'custom_local'",
        )

    confirm_prod = body.get("confirm_production", False)
    if not isinstance(confirm_prod, bool):
        return json_error(400, "invalid_field_type", "'confirm_production' must be a boolean")

    ep_meta = await asyncio.to_thread(endpoint_repo.get_by_id, event.endpoint_id)
    bundle = await asyncio.to_thread(endpoint_repo.get_with_secrets_by_slug, ep_meta.slug)

    if dest_raw == "production":
        # INV-06: MCP tokens cannot trigger production replays unless explicitly permitted.
        if principal.role == "mcp_local" and not config.mcp_allow_prod_replay:
            return json_error(
                403,
                "mcp_production_replay_disabled",
                "MCP tokens are restricted to localhost replays "
                "unless HOOKSPLIT_MCP_ALLOW_PROD_REPLAY=true",
            )
        if not confirm_prod:
            return json_error(
                400,
                "confirmation_required",
                "Replaying to production requires 'confirm_production': true (INV-06)",
            )
        if event.status in {"delivering", "delivering_sync"}:
            return json_error(
                409,
                "delivery_in_progress",
                "Event is currently in-flight to production; wait for completion before replaying",
            )
        destination_url = bundle.endpoint.target_url
        is_prod = True
        audit_action = "event.replay_production"
    else:
        custom_url_raw = body.get("custom_url")
        if not isinstance(custom_url_raw, str) or not custom_url_raw.strip():
            return json_error(
                400,
                "custom_url_required",
                "'custom_url' is required when destination is 'custom_local'",
            )
        try:
            destination_url = validate_loopback_only_url(custom_url_raw)
        except SSRFBlockedError as exc:
            return json_error(400, "invalid_local_replay_url", str(exc))
        is_prod = False
        audit_action = "event.replay_local"

    attempt_rec, _http_res = await delivery_worker.execute_delivery(
        event=event,
        bundle=bundle,
        destination_url=destination_url,
        is_production_target=is_prod,
        attempt_kind="manual_replay",
    )
    updated_event = await asyncio.to_thread(event_repo.get_by_id, event.id)

    await asyncio.to_thread(
        lambda: audit_repo.append(
            actor=principal.actor,
            action=audit_action,
            target_type="event",
            target_id=event.id,
            detail={
                "destination": dest_raw,
                "destination_url": destination_url,
                "outcome": attempt_rec.outcome,
                "response_status": attempt_rec.response_status,
            },
            client_ip=extract_client_ip(request),
        )
    )

    return json_response(
        {
            "event_id": updated_event.id,
            "event_status": updated_event.status,
            "attempt": _serialize_attempt(attempt_rec),
        }
    )


async def handle_endpoint_replay_dlq(
    request: Request,
    *,
    config: AppConfig,
    endpoint_repo: EndpointRepository,
    event_repo: EventRepository,
    token_repo: ApiTokenRepository,
    audit_repo: AuditLogRepository,
    delivery_worker: DeliveryWorker,
    clock_ms: Callable[[], int] = lambda: int(time.time() * 1000),
) -> JSONResponse:
    principal, err = await authenticate_bearer(
        request,
        config=config,
        token_repo=token_repo,
        allowed_roles={"admin"},
    )
    if err is not None or principal is None:
        return err or json_error(401, "authentication_required", "Unauthorized")

    slug = str(request.path_params.get("slug", "")).strip().lower()
    try:
        endpoint = await asyncio.to_thread(endpoint_repo.get_by_slug, slug)
    except NotFoundError as exc:
        return json_error(404, "endpoint_not_found", str(exc))

    try:
        body = await read_bounded_json_object(request)
    except AdminPayloadError as exc:
        return json_error(exc.status_code, exc.code, exc.message)

    confirm_prod = body.get("confirm_production", False)
    if confirm_prod is not True:
        return json_error(
            400,
            "confirmation_required",
            "Batch DLQ replay requires 'confirm_production': true (INV-06)",
        )

    max_events_raw = body.get("max_events", 100)
    if isinstance(max_events_raw, bool) or not isinstance(max_events_raw, int):
        return json_error(400, "invalid_field_type", "'max_events' must be an integer")
    if not (1 <= max_events_raw <= 500):
        return json_error(400, "invalid_max_events", "'max_events' must be between 1 and 500")

    now_ms = clock_ms()
    requeued_ids = await asyncio.to_thread(
        event_repo.requeue_dead_letters,
        endpoint_id=endpoint.id,
        max_events=max_events_raw,
        now_ms=now_ms,
    )
    if requeued_ids:
        delivery_worker.notify()

    await asyncio.to_thread(
        lambda: audit_repo.append(
            actor=principal.actor,
            action="endpoint.replay_dlq",
            target_type="endpoint",
            target_id=endpoint.id,
            detail={"slug": slug, "requeued_count": len(requeued_ids)},
            client_ip=extract_client_ip(request),
        )
    )

    return json_response(
        {
            "endpoint_slug": slug,
            "requeued_count": len(requeued_ids),
            "event_ids": requeued_ids,
        }
    )
