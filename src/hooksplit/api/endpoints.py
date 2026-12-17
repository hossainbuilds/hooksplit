"""Endpoints management REST API (/api/v1/endpoints) (INV-09)."""

from __future__ import annotations

import asyncio
import sqlite3
from typing import Any, cast

from starlette.requests import Request
from starlette.responses import JSONResponse

from hooksplit.api.auth import AuthPrincipal, authenticate_bearer, extract_client_ip
from hooksplit.api.errors import (
    AdminPayloadError,
    json_error,
    json_response,
    read_bounded_json_object,
)
from hooksplit.config import AppConfig
from hooksplit.exceptions import ConfigError, ConflictError, NotFoundError, StorageError
from hooksplit.providers import get_provider_adapter
from hooksplit.storage import (
    DEFAULT_REDACTED_HEADERS,
    ApiTokenRepository,
    AuditLogRepository,
    DeliveryMode,
    EndpointCreateInput,
    EndpointRecord,
    EndpointRepository,
    EndpointSecrets,
    EndpointUpdateInput,
    ProviderName,
    SQLiteEngine,
)
from hooksplit.storage.models import VALID_DELIVERY_MODES, VALID_PROVIDERS


def _serialize_endpoint(
    record: EndpointRecord,
    *,
    counts: tuple[int, int] = (0, 0),
) -> dict[str, Any]:
    queued_count, dlq_count = counts
    return {
        "id": record.id,
        "slug": record.slug,
        "name": record.name,
        "provider": record.provider,
        "delivery_mode": record.delivery_mode,
        "target_url": record.target_url,
        "secrets_configured": list(record.secrets_configured),
        "reject_invalid_sig": record.reject_invalid_sig,
        "max_attempts": record.max_attempts,
        "timeout_ms": record.timeout_ms,
        "concurrency_limit": record.concurrency_limit,
        "retry_on_4xx": record.retry_on_4xx,
        "rate_limit_rps": record.rate_limit_rps,
        "redact_headers": list(record.redact_headers),
        "redact_json_paths": list(record.redact_json_paths),
        "circuit_state": record.circuit_state,
        "consecutive_failures": record.consecutive_failures,
        "circuit_open_until_ms": record.circuit_open_until_ms,
        "is_enabled": record.is_enabled,
        "queued_count": queued_count,
        "dead_letter_count": dlq_count,
        "created_at_ms": record.created_at_ms,
        "updated_at_ms": record.updated_at_ms,
    }


def _fetch_endpoint_queue_counts(conn: sqlite3.Connection) -> dict[str, tuple[int, int]]:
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
    out: dict[str, tuple[int, int]] = {}
    for row in rows:
        out[str(row["endpoint_id"])] = (
            int(row["q_cnt"] or 0),
            int(row["dlq_cnt"] or 0),
        )
    return out


def _parse_secrets_field(
    raw_secrets: Any,
    *,
    base: EndpointSecrets | None = None,
) -> EndpointSecrets:
    if raw_secrets is None:
        return base if base is not None else EndpointSecrets()
    if not isinstance(raw_secrets, dict):
        raise AdminPayloadError(400, "invalid_secrets", "'secrets' must be a JSON object")
    allowed_keys = {
        "signing_secret",
        "verify_token",
        "public_key_hex",
        "downstream_signing_secret",
    }
    unknown = set(raw_secrets.keys()) - allowed_keys
    if unknown:
        raise AdminPayloadError(
            400,
            "invalid_secrets",
            f"Unknown secret slot(s): {', '.join(sorted(unknown))}",
        )
    merged = base.to_dict() if base is not None else {}
    for key, val in raw_secrets.items():
        if val is None or val == "":
            merged[key] = None
        elif isinstance(val, str):
            merged[key] = val
        else:
            raise AdminPayloadError(
                400,
                "invalid_secrets",
                f"Secret slot {key!r} must be a string or null",
            )
    return EndpointSecrets.from_dict(merged)


def _parse_strict_str(raw: Any, field_name: str) -> str:
    if not isinstance(raw, str):
        raise AdminPayloadError(
            400,
            "invalid_field_type",
            f"{field_name!r} must be a string",
        )
    return raw.strip()


def _parse_str_list(raw: Any, field_name: str) -> tuple[str, ...]:
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise AdminPayloadError(
            400,
            "invalid_field_type",
            f"{field_name!r} must be a list of strings",
        )
    return tuple(raw)


def _parse_strict_int(raw: Any, field_name: str) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise AdminPayloadError(
            400,
            "invalid_field_type",
            f"{field_name!r} must be an integer",
        )
    return raw


def _parse_strict_bool(raw: Any, field_name: str) -> bool:
    if not isinstance(raw, bool):
        raise AdminPayloadError(
            400,
            "invalid_field_type",
            f"{field_name!r} must be a boolean",
        )
    return raw


async def handle_endpoints_collection(
    request: Request,
    *,
    config: AppConfig,
    sqlite_engine: SQLiteEngine,
    endpoint_repo: EndpointRepository,
    token_repo: ApiTokenRepository,
    audit_repo: AuditLogRepository,
) -> JSONResponse:
    if request.method == "GET":
        principal, err = await authenticate_bearer(
            request,
            config=config,
            token_repo=token_repo,
            allowed_roles={"admin", "operator", "mcp_local"},
        )
        if err is not None or principal is None:
            return err or json_error(401, "authentication_required", "Unauthorized")

        endpoints = await asyncio.to_thread(endpoint_repo.list_all)
        counts_map = await sqlite_engine.read(_fetch_endpoint_queue_counts)
        items = [
            _serialize_endpoint(ep, counts=counts_map.get(ep.id, (0, 0)))
            for ep in endpoints
            if principal.can_access_endpoint(ep.id)
        ]
        return json_response({"endpoints": items})

    principal, err = await authenticate_bearer(
        request,
        config=config,
        token_repo=token_repo,
        allowed_roles={"admin"},
    )
    if err is not None or principal is None:
        return err or json_error(401, "authentication_required", "Unauthorized")

    try:
        body = await read_bounded_json_object(request)
        slug = _parse_strict_str(body.get("slug", ""), "slug")
        name = _parse_strict_str(body.get("name", ""), "name")
        provider_raw = _parse_strict_str(body.get("provider", ""), "provider").lower()
        target_url = _parse_strict_str(body.get("target_url", ""), "target_url")
        default_mode = "sync_passthrough" if provider_raw == "discord" else "async_queue"
        delivery_raw = (
            _parse_strict_str(body["delivery_mode"], "delivery_mode").lower()
            if "delivery_mode" in body
            else default_mode
        )

        if provider_raw not in VALID_PROVIDERS:
            return json_error(400, "invalid_provider", f"Unknown provider {provider_raw!r}")
        if delivery_raw not in VALID_DELIVERY_MODES:
            return json_error(
                400, "invalid_delivery_mode", f"Unknown delivery_mode {delivery_raw!r}"
            )

        try:
            adapter = get_provider_adapter(provider_raw)
        except ConfigError as exc:
            return json_error(400, "provider_not_implemented", str(exc))

        secrets = _parse_secrets_field(body.get("secrets"))
        reject_invalid = (
            _parse_strict_bool(body["reject_invalid_sig"], "reject_invalid_sig")
            if "reject_invalid_sig" in body
            else True
        )
        secret_err = adapter.validate_secrets_config(secrets, reject_invalid_sig=reject_invalid)
        if secret_err is not None:
            return json_error(400, "signature_secret_required", secret_err)

        create_input = EndpointCreateInput(
            slug=slug,
            name=name,
            provider=cast(ProviderName, provider_raw),
            target_url=target_url,
            secrets=secrets,
            delivery_mode=cast(DeliveryMode, delivery_raw),
            reject_invalid_sig=reject_invalid,
            max_attempts=(
                _parse_strict_int(body["max_attempts"], "max_attempts")
                if "max_attempts" in body
                else 8
            ),
            timeout_ms=(
                _parse_strict_int(body["timeout_ms"], "timeout_ms")
                if body.get("timeout_ms") is not None
                else None
            ),
            concurrency_limit=(
                _parse_strict_int(body["concurrency_limit"], "concurrency_limit")
                if "concurrency_limit" in body
                else 5
            ),
            retry_on_4xx=(
                _parse_strict_bool(body["retry_on_4xx"], "retry_on_4xx")
                if "retry_on_4xx" in body
                else False
            ),
            rate_limit_rps=(
                _parse_strict_int(body["rate_limit_rps"], "rate_limit_rps")
                if "rate_limit_rps" in body
                else 100
            ),
            redact_headers=(
                _parse_str_list(body["redact_headers"], "redact_headers")
                if "redact_headers" in body
                else tuple(sorted(DEFAULT_REDACTED_HEADERS))
            ),
            redact_json_paths=(
                _parse_str_list(body["redact_json_paths"], "redact_json_paths")
                if "redact_json_paths" in body
                else ()
            ),
            is_enabled=(
                _parse_strict_bool(body["is_enabled"], "is_enabled")
                if "is_enabled" in body
                else True
            ),
        )
    except AdminPayloadError as exc:
        return json_error(exc.status_code, exc.code, exc.message)

    try:
        created = await asyncio.to_thread(endpoint_repo.create, create_input)
    except ConflictError as exc:
        return json_error(409, "endpoint_slug_conflict", str(exc))
    except StorageError as exc:
        return json_error(400, "invalid_endpoint_config", str(exc))

    await asyncio.to_thread(
        lambda: audit_repo.append(
            actor=principal.actor,
            action="endpoint.create",
            target_type="endpoint",
            target_id=created.id,
            detail={"slug": created.slug, "provider": created.provider},
            client_ip=extract_client_ip(request),
        )
    )
    return json_response(_serialize_endpoint(created), status_code=201)


async def handle_endpoint_item(
    request: Request,
    *,
    config: AppConfig,
    sqlite_engine: SQLiteEngine,
    endpoint_repo: EndpointRepository,
    token_repo: ApiTokenRepository,
    audit_repo: AuditLogRepository,
) -> JSONResponse:
    slug = str(request.path_params.get("slug", "")).strip().lower()

    if request.method == "GET":
        principal, err = await authenticate_bearer(
            request,
            config=config,
            token_repo=token_repo,
            allowed_roles={"admin", "operator", "mcp_local"},
        )
        if err is not None or principal is None:
            return err or json_error(401, "authentication_required", "Unauthorized")
        try:
            record = await asyncio.to_thread(endpoint_repo.get_by_slug, slug)
        except NotFoundError as exc:
            return json_error(404, "endpoint_not_found", str(exc))
        if not principal.can_access_endpoint(record.id):
            return json_error(403, "insufficient_permissions", "Endpoint is outside token scope")
        counts_map = await sqlite_engine.read(_fetch_endpoint_queue_counts)
        return json_response(_serialize_endpoint(record, counts=counts_map.get(record.id, (0, 0))))

    principal, err = await authenticate_bearer(
        request,
        config=config,
        token_repo=token_repo,
        allowed_roles={"admin"},
    )
    if err is not None or principal is None:
        return err or json_error(401, "authentication_required", "Unauthorized")

    if request.method == "DELETE":
        purge = request.query_params.get("purge_events", "").strip().lower() in {"1", "true"}
        try:
            target = await asyncio.to_thread(endpoint_repo.get_by_slug, slug)
            await asyncio.to_thread(lambda: endpoint_repo.delete_by_slug(slug, purge_events=purge))
        except NotFoundError as exc:
            return json_error(404, "endpoint_not_found", str(exc))
        except ConflictError as exc:
            return json_error(409, "endpoint_has_events", str(exc))

        await asyncio.to_thread(
            lambda: audit_repo.append(
                actor=principal.actor,
                action="endpoint.delete",
                target_type="endpoint",
                target_id=target.id,
                detail={"slug": slug, "purge_events": purge},
                client_ip=extract_client_ip(request),
            )
        )
        return json_response({"deleted": True, "slug": slug})

    # PATCH /api/v1/endpoints/{slug}
    return await _patch_endpoint(
        request,
        slug=slug,
        principal=principal,
        sqlite_engine=sqlite_engine,
        endpoint_repo=endpoint_repo,
        audit_repo=audit_repo,
    )


async def _patch_endpoint(
    request: Request,
    *,
    slug: str,
    principal: AuthPrincipal,
    sqlite_engine: SQLiteEngine,
    endpoint_repo: EndpointRepository,
    audit_repo: AuditLogRepository,
) -> JSONResponse:
    try:
        existing_bundle = await asyncio.to_thread(endpoint_repo.get_with_secrets_by_slug, slug)
    except NotFoundError as exc:
        return json_error(404, "endpoint_not_found", str(exc))

    try:
        body = await read_bounded_json_object(request)
        delivery_mode: DeliveryMode | None = None
        if "delivery_mode" in body:
            dm_raw = _parse_strict_str(body["delivery_mode"], "delivery_mode").lower()
            if dm_raw not in VALID_DELIVERY_MODES:
                return json_error(400, "invalid_delivery_mode", f"Unknown delivery_mode {dm_raw!r}")
            delivery_mode = cast(DeliveryMode, dm_raw)

        new_secrets = (
            _parse_secrets_field(body["secrets"], base=existing_bundle.secrets)
            if "secrets" in body
            else None
        )
        new_reject = (
            _parse_strict_bool(body["reject_invalid_sig"], "reject_invalid_sig")
            if "reject_invalid_sig" in body
            else None
        )

        effective_secrets = new_secrets if new_secrets is not None else existing_bundle.secrets
        effective_reject = (
            new_reject if new_reject is not None else existing_bundle.endpoint.reject_invalid_sig
        )
        adapter = get_provider_adapter(existing_bundle.endpoint.provider)
        secret_err = adapter.validate_secrets_config(
            effective_secrets,
            reject_invalid_sig=effective_reject,
        )
        if secret_err is not None:
            return json_error(400, "signature_secret_required", secret_err)

        patch = EndpointUpdateInput(
            name=_parse_strict_str(body["name"], "name") if "name" in body else None,
            target_url=(
                _parse_strict_str(body["target_url"], "target_url")
                if "target_url" in body
                else None
            ),
            delivery_mode=delivery_mode,
            secrets=new_secrets,
            reject_invalid_sig=new_reject,
            max_attempts=(
                _parse_strict_int(body["max_attempts"], "max_attempts")
                if "max_attempts" in body
                else None
            ),
            timeout_ms=(
                _parse_strict_int(body["timeout_ms"], "timeout_ms")
                if "timeout_ms" in body
                else None
            ),
            concurrency_limit=(
                _parse_strict_int(body["concurrency_limit"], "concurrency_limit")
                if "concurrency_limit" in body
                else None
            ),
            retry_on_4xx=(
                _parse_strict_bool(body["retry_on_4xx"], "retry_on_4xx")
                if "retry_on_4xx" in body
                else None
            ),
            rate_limit_rps=(
                _parse_strict_int(body["rate_limit_rps"], "rate_limit_rps")
                if "rate_limit_rps" in body
                else None
            ),
            redact_headers=(
                _parse_str_list(body["redact_headers"], "redact_headers")
                if "redact_headers" in body
                else None
            ),
            redact_json_paths=(
                _parse_str_list(body["redact_json_paths"], "redact_json_paths")
                if "redact_json_paths" in body
                else None
            ),
            is_enabled=(
                _parse_strict_bool(body["is_enabled"], "is_enabled")
                if "is_enabled" in body
                else None
            ),
        )
    except AdminPayloadError as exc:
        return json_error(exc.status_code, exc.code, exc.message)

    try:
        updated = await asyncio.to_thread(endpoint_repo.update_by_slug, slug, patch)
    except StorageError as exc:
        return json_error(400, "invalid_endpoint_config", str(exc))

    await asyncio.to_thread(
        lambda: audit_repo.append(
            actor=principal.actor,
            action="endpoint.update",
            target_type="endpoint",
            target_id=updated.id,
            detail={"slug": updated.slug, "fields": sorted(body.keys())},
            client_ip=extract_client_ip(request),
        )
    )
    counts_map = await sqlite_engine.read(_fetch_endpoint_queue_counts)
    return json_response(_serialize_endpoint(updated, counts=counts_map.get(updated.id, (0, 0))))
