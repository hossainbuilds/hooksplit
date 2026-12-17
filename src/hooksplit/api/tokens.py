"""Bearer API tokens management REST API (/api/v1/tokens) (INV-09)."""

from __future__ import annotations

import asyncio
from typing import Any, cast

from starlette.requests import Request
from starlette.responses import JSONResponse

from hooksplit.api.auth import authenticate_bearer, extract_client_ip
from hooksplit.api.errors import (
    AdminPayloadError,
    json_error,
    json_response,
    read_bounded_json_object,
)
from hooksplit.config import AppConfig
from hooksplit.exceptions import NotFoundError, StorageError
from hooksplit.storage import (
    ApiTokenRecord,
    ApiTokenRepository,
    AuditLogRepository,
    SQLiteEngine,
    TokenRole,
    resolve_endpoint_identifiers,
)
from hooksplit.storage.models import VALID_TOKEN_ROLES


def _serialize_token(record: ApiTokenRecord) -> dict[str, Any]:
    return {
        "id": record.id,
        "name": record.name,
        "token_prefix": record.token_prefix,
        "role": record.role,
        "scoped_endpoint_ids": (
            list(record.scoped_endpoint_ids) if record.scoped_endpoint_ids is not None else None
        ),
        "expires_at_ms": record.expires_at_ms,
        "last_used_at_ms": record.last_used_at_ms,
        "revoked_at_ms": record.revoked_at_ms,
        "created_at_ms": record.created_at_ms,
    }


async def handle_tokens_collection(
    request: Request,
    *,
    config: AppConfig,
    sqlite_engine: SQLiteEngine,
    token_repo: ApiTokenRepository,
    audit_repo: AuditLogRepository,
) -> JSONResponse:
    principal, err = await authenticate_bearer(
        request,
        config=config,
        token_repo=token_repo,
        allowed_roles={"admin"},
    )
    if err is not None or principal is None:
        return err or json_error(401, "authentication_required", "Unauthorized")

    if request.method == "GET":
        tokens = await asyncio.to_thread(token_repo.list_all)
        return json_response({"tokens": [_serialize_token(t) for t in tokens]})

    try:
        body = await read_bounded_json_object(request)
        raw_name = body.get("name", "")
        raw_role = body.get("role", "")
        if not isinstance(raw_name, str) or not isinstance(raw_role, str):
            return json_error(400, "invalid_field_type", "'name' and 'role' must be strings")
        name = raw_name.strip()
        role_raw = raw_role.strip().lower()
        if role_raw not in VALID_TOKEN_ROLES:
            return json_error(400, "invalid_role", f"Invalid token role {role_raw!r}")

        scoped_raw = body.get("scoped_endpoint_ids")
        scoped_ids: list[str] | None = None
        if scoped_raw is not None:
            if not isinstance(scoped_raw, list) or not all(isinstance(x, str) for x in scoped_raw):
                return json_error(
                    400,
                    "invalid_scoped_endpoints",
                    "'scoped_endpoint_ids' must be a list of endpoint slug or ID strings",
                )
            try:
                scoped_ids = await asyncio.to_thread(
                    resolve_endpoint_identifiers,
                    sqlite_engine,
                    list(scoped_raw),
                )
            except StorageError as exc:
                return json_error(400, "invalid_scoped_endpoints", str(exc))

        expires_raw = body.get("expires_at_ms")
        expires_at_ms: int | None = None
        if expires_raw is not None:
            if isinstance(expires_raw, bool) or not isinstance(expires_raw, int):
                return json_error(
                    400, "invalid_expires_at_ms", "'expires_at_ms' must be an integer"
                )
            expires_at_ms = expires_raw
    except AdminPayloadError as exc:
        return json_error(exc.status_code, exc.code, exc.message)

    try:
        record, raw_token = await asyncio.to_thread(
            lambda: token_repo.create(
                name=name,
                role=cast(TokenRole, role_raw),
                scoped_endpoint_ids=scoped_ids,
                expires_at_ms=expires_at_ms,
            )
        )
    except StorageError as exc:
        return json_error(400, "invalid_token_request", str(exc))

    await asyncio.to_thread(
        lambda: audit_repo.append(
            actor=principal.actor,
            action="token.create",
            target_type="token",
            target_id=record.id,
            detail={"name": record.name, "role": record.role},
            client_ip=extract_client_ip(request),
        )
    )
    payload = _serialize_token(record)
    payload["token"] = raw_token
    return json_response(payload, status_code=201)


async def handle_token_revoke(
    request: Request,
    *,
    config: AppConfig,
    token_repo: ApiTokenRepository,
    audit_repo: AuditLogRepository,
) -> JSONResponse:
    principal, err = await authenticate_bearer(
        request,
        config=config,
        token_repo=token_repo,
        allowed_roles={"admin"},
    )
    if err is not None or principal is None:
        return err or json_error(401, "authentication_required", "Unauthorized")

    token_id = str(request.path_params.get("token_id", "")).strip()
    try:
        await asyncio.to_thread(token_repo.revoke, token_id)
    except NotFoundError as exc:
        return json_error(404, "token_not_found", str(exc))

    await asyncio.to_thread(
        lambda: audit_repo.append(
            actor=principal.actor,
            action="token.revoke",
            target_type="token",
            target_id=token_id,
            client_ip=extract_client_ip(request),
        )
    )
    return json_response({"revoked": True, "id": token_id})
