"""Standardized JSON error responses and bounded admin JSON body parsing."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse

from hooksplit.crypto import generate_id

_MAX_ADMIN_JSON_BYTES = 65_536
_SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}


class AdminPayloadError(Exception):
    """Raised when an admin API JSON request body is malformed or oversized."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def json_response(
    payload: Any,
    *,
    status_code: int = 200,
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    merged = dict(_SECURITY_HEADERS)
    if headers:
        merged.update(headers)
    return JSONResponse(payload, status_code=status_code, headers=merged)


def json_error(
    status_code: int,
    code: str,
    message: str,
    *,
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    body = {
        "error": {
            "code": code,
            "message": message,
            "request_id": generate_id("req"),
        }
    }
    return json_response(body, status_code=status_code, headers=headers)


async def read_bounded_json_object(
    request: Request,
    *,
    max_bytes: int = _MAX_ADMIN_JSON_BYTES,
) -> dict[str, Any]:
    """Stream and parse a JSON object body with an explicit byte ceiling (INV-12)."""
    buf = bytearray()
    async for chunk in request.stream():
        if len(buf) + len(chunk) > max_bytes:
            raise AdminPayloadError(
                413,
                "payload_too_large",
                f"Admin JSON body must not exceed {max_bytes} bytes",
            )
        buf.extend(chunk)

    if not buf:
        raise AdminPayloadError(400, "empty_request_body", "Request body must be a JSON object")

    try:
        parsed = json.loads(buf.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AdminPayloadError(400, "invalid_json", f"Malformed JSON body: {exc}") from exc

    if not isinstance(parsed, dict):
        raise AdminPayloadError(400, "invalid_json_type", "JSON body must be an object")
    return parsed
