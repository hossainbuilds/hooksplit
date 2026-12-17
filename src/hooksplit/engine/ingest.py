"""Streaming raw-byte webhook ingestion handler (/in/{slug}) (INV-01, INV-03, INV-11, INV-12)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from typing import TYPE_CHECKING

from starlette.requests import Request
from starlette.responses import Response

from hooksplit.api.errors import json_error, json_response
from hooksplit.config import AppConfig
from hooksplit.engine.rate_limit import EndpointRateLimiter
from hooksplit.exceptions import ConfigError, NotFoundError, StorageError
from hooksplit.providers import (
    HeaderMap,
    get_provider_adapter,
    parse_discord_interaction_type,
)
from hooksplit.storage import (
    EndpointRepository,
    EndpointWithSecrets,
    EventCreateInput,
    EventRecord,
    EventRepository,
    EventStatus,
)
from hooksplit.tap import TapEventEnvelope, TapHub

if TYPE_CHECKING:
    from hooksplit.engine.worker import DeliveryWorker

_MAX_HEADER_COUNT = 128


class _BodyTooLargeError(Exception):
    pass


async def _read_bounded_raw_body(request: Request, max_bytes: int) -> bytes:
    """Read unmodified raw body chunks directly from ASGI receive, aborting on overflow."""
    buf = bytearray()
    async for chunk in request.stream():
        if not chunk:
            continue
        if len(buf) + len(chunk) > max_bytes:
            raise _BodyTooLargeError
        buf.extend(chunk)
    return bytes(buf)


def _extract_raw_headers(
    request: Request,
    *,
    max_header_bytes: int,
) -> tuple[HeaderMap | None, Response | None]:
    raw_headers: list[tuple[bytes, bytes]] = list(request.scope.get("headers", []))
    if len(raw_headers) > _MAX_HEADER_COUNT:
        return None, json_error(
            431,
            "too_many_headers",
            f"Request header count exceeds maximum of {_MAX_HEADER_COUNT}",
        )
    total_bytes = 0
    decoded_pairs: list[tuple[str, str]] = []
    for k_bytes, v_bytes in raw_headers:
        total_bytes += len(k_bytes) + len(v_bytes)
        if total_bytes > max_header_bytes:
            return None, json_error(
                431,
                "headers_too_large",
                f"Total header size exceeds maximum of {max_header_bytes} bytes",
            )
        decoded_pairs.append((k_bytes.decode("latin-1"), v_bytes.decode("latin-1")))
    return HeaderMap(decoded_pairs), None


async def handle_webhook_ingest(
    request: Request,
    *,
    config: AppConfig,
    endpoint_repo: EndpointRepository,
    event_repo: EventRepository,
    rate_limiter: EndpointRateLimiter,
    delivery_worker: DeliveryWorker | None = None,
    tap_hub: TapHub | None = None,
    clock_epoch: Callable[[], int] = lambda: int(time.time()),
    clock_ms: Callable[[], int] | None = None,
) -> Response:
    """Process an inbound webhook or provider handshake on /in/{slug}."""
    header_map, header_err = _extract_raw_headers(
        request,
        max_header_bytes=config.max_header_bytes,
    )
    if header_err is not None or header_map is None:
        return header_err or json_error(431, "headers_too_large", "Headers rejected")

    slug = str(request.path_params.get("slug", "")).strip().lower()
    if not slug:
        return json_error(404, "endpoint_not_found", "Webhook endpoint not found")

    try:
        bundle = await asyncio.to_thread(endpoint_repo.get_with_secrets_by_slug, slug)
    except NotFoundError:
        return json_error(404, "endpoint_not_found", f"Webhook endpoint {slug!r} not found")
    except StorageError:
        return json_error(
            503,
            "storage_unavailable",
            "Temporary storage read error; retry shortly",
            headers={"Retry-After": "5"},
        )

    endpoint = bundle.endpoint
    if not endpoint.is_enabled:
        return json_error(404, "endpoint_disabled", f"Webhook endpoint {slug!r} is disabled")

    allowed, retry_after = rate_limiter.allow(endpoint.id, endpoint.rate_limit_rps)
    if not allowed:
        return json_error(
            429,
            "rate_limit_exceeded",
            "Endpoint inbound rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )

    # Reject disallowed PUT/PATCH methods before reading request body bytes.
    if request.method in {"PUT", "PATCH"} and endpoint.provider != "generic":
        return json_error(
            405,
            "method_not_allowed",
            f"Provider {endpoint.provider!r} only accepts POST webhook deliveries",
            headers={"Allow": "POST"},
        )

    try:
        adapter = get_provider_adapter(endpoint.provider)
    except ConfigError as exc:
        return json_error(501, "provider_not_implemented", str(exc))

    now_ms = clock_ms() if clock_ms is not None else (clock_epoch() * 1000)
    now_epoch = now_ms // 1000

    # GET requests never carry webhook payload bodies; check GET handshakes without buffering body.
    if request.method == "GET":
        handshake = adapter.handle_handshake(
            method="GET",
            query_params=dict(request.query_params),
            headers=header_map,
            raw_body=b"",
            secrets=bundle.secrets,
            now_epoch=now_epoch,
        )
        if handshake is not None:
            resp_headers = {
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
                **handshake.headers,
            }
            return Response(
                content=handshake.body,
                status_code=handshake.status_code,
                media_type=handshake.content_type,
                headers=resp_headers,
            )
        return json_error(
            405,
            "method_not_allowed",
            f"Provider {endpoint.provider!r} does not accept GET webhook deliveries",
            headers={"Allow": "POST"},
        )

    content_length_raw = header_map.get("content-length")
    if content_length_raw is not None:
        stripped_cl = content_length_raw.strip()
        if not stripped_cl.isdigit():
            return json_error(400, "invalid_content_length", "Malformed Content-Length header")
        if int(stripped_cl) > config.max_body_bytes:
            return json_error(
                413,
                "payload_too_large",
                f"Payload exceeds maximum allowed size of {config.max_body_bytes} bytes",
            )

    try:
        raw_body = await _read_bounded_raw_body(request, config.max_body_bytes)
    except _BodyTooLargeError:
        return json_error(
            413,
            "payload_too_large",
            f"Payload exceeds maximum allowed size of {config.max_body_bytes} bytes",
        )

    handshake = adapter.handle_handshake(
        method=request.method,
        query_params=dict(request.query_params),
        headers=header_map,
        raw_body=raw_body,
        secrets=bundle.secrets,
        now_epoch=now_epoch,
    )
    if handshake is not None:
        resp_headers = {
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
            **handshake.headers,
        }
        return Response(
            content=handshake.body,
            status_code=handshake.status_code,
            media_type=handshake.content_type,
            headers=resp_headers,
        )

    verification = adapter.verify(
        headers=header_map,
        raw_body=raw_body,
        secrets=bundle.secrets,
        now_epoch=now_epoch,
    )
    if not verification.is_valid and endpoint.reject_invalid_sig:
        return json_error(
            401,
            verification.error_code or "invalid_signature",
            verification.error_message or "Webhook signature verification failed",
        )

    metadata = adapter.extract_metadata(headers=header_map, raw_body=raw_body)
    raw_query = request.scope.get("query_string", b"")
    query_str = raw_query.decode("latin-1") if isinstance(raw_query, (bytes, bytearray)) else ""

    # Determine synchronous passthrough vs. auto-defer vs. standard async queue (INV-07, ADR-005).
    run_sync_passthrough = endpoint.delivery_mode == "sync_passthrough"
    return_discord_defer = False
    sync_timeout_override: int | None = None

    if endpoint.delivery_mode == "discord_auto_defer":
        interaction_type = parse_discord_interaction_type(raw_body)
        if interaction_type == 4:
            # Discord autocomplete (type 4) cannot be deferred with type 5; relay synchronously.
            run_sync_passthrough = True
            sync_timeout_override = min(endpoint.timeout_ms, 2500)
        else:
            return_discord_defer = True

    initial_status: EventStatus = "delivering_sync" if run_sync_passthrough else "queued"

    event_input = EventCreateInput(
        endpoint_id=endpoint.id,
        provider=endpoint.provider,
        provider_event_id=metadata.provider_event_id,
        provider_event_type=metadata.provider_event_type,
        http_method=request.method,
        query_string=query_str,
        headers=header_map.pairs,
        raw_body=raw_body,
        signature_valid=verification.db_flag,
        signature_error=verification.error_code,
        status=initial_status,
        redact_headers=endpoint.redact_headers,
        redact_json_paths=endpoint.redact_json_paths,
    )

    try:
        created = await asyncio.to_thread(lambda: event_repo.create(event_input, now_ms=now_ms))
    except StorageError:
        # INV-03: Never acknowledge 2xx if durable persistence failed.
        return json_error(
            503,
            "storage_unavailable",
            "Failed to persist webhook event durably; retry later",
            headers={"Retry-After": "5"},
        )

    # INV-05: Publish non-blocking read-only snapshot to active local WebSocket taps.
    if tap_hub is not None and tap_hub.active_subscriber_count > 0:
        tap_hub.publish(
            TapEventEnvelope(
                event_id=created.id,
                endpoint_id=endpoint.id,
                endpoint_slug=endpoint.slug,
                provider=created.provider,
                provider_event_id=created.provider_event_id,
                provider_event_type=created.provider_event_type,
                http_method=created.http_method,
                query_string=created.query_string,
                headers=created.headers,
                raw_body=created.raw_body,
                signature_valid=created.signature_valid,
                received_at_ms=created.received_at_ms,
                redact_header_names=endpoint.redact_headers,
            )
        )

    if run_sync_passthrough:
        return await _execute_sync_passthrough_response(
            event=created,
            bundle=bundle,
            delivery_worker=delivery_worker,
            timeout_ms_override=sync_timeout_override,
        )

    if delivery_worker is not None:
        delivery_worker.notify()

    if return_discord_defer:
        return Response(
            content=b'{"type":5}',
            status_code=200,
            media_type="application/json",
            headers={
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
                "X-HookSplit-Event-Id": created.id,
            },
        )

    return json_response(
        {
            "received": True,
            "event_id": created.id,
        },
        status_code=200,
    )


async def _execute_sync_passthrough_response(
    *,
    event: EventRecord,
    bundle: EndpointWithSecrets,
    delivery_worker: DeliveryWorker | None,
    timeout_ms_override: int | None,
) -> Response:
    if delivery_worker is None:
        return json_error(
            503,
            "delivery_worker_unavailable",
            "Synchronous passthrough worker is not initialized",
            headers={"X-HookSplit-Event-Id": event.id},
        )

    _attempt, http_res = await delivery_worker.execute_sync_delivery(
        event=event,
        bundle=bundle,
        timeout_ms_override=timeout_ms_override,
    )

    if http_res.response_status is not None:
        downstream_ct = "application/json"
        if http_res.response_headers:
            for h_name, h_val in http_res.response_headers:
                if h_name.strip().lower() == "content-type" and h_val.strip():
                    downstream_ct = h_val.strip()
                    break
        return Response(
            content=http_res.response_body_excerpt or b"",
            status_code=http_res.response_status,
            media_type=downstream_ct,
            headers={
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
                "X-HookSplit-Event-Id": event.id,
            },
        )

    if http_res.outcome == "timeout":
        return json_error(
            504,
            "downstream_timeout",
            http_res.error_detail or "Downstream synchronous target timed out",
            headers={"X-HookSplit-Event-Id": event.id},
        )

    return json_error(
        502,
        "downstream_unreachable",
        http_res.error_detail or "Downstream synchronous target unreachable",
        headers={"X-HookSplit-Event-Id": event.id},
    )
