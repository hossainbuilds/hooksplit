"""Bearer API token authentication and role-based access control (INV-02, INV-10)."""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Container
from dataclasses import dataclass

from starlette.requests import Request
from starlette.responses import JSONResponse

from hooksplit.api.errors import json_error
from hooksplit.config import AppConfig, is_loopback_host
from hooksplit.crypto import constant_time_equal
from hooksplit.storage import ApiTokenRepository, TokenRole


@dataclass(frozen=True, slots=True)
class AuthPrincipal:
    """Authenticated caller identity and RBAC privileges."""

    actor: str
    role: TokenRole
    scoped_endpoint_ids: tuple[str, ...] | None = None

    def can_access_endpoint(self, endpoint_id: str) -> bool:
        if self.scoped_endpoint_ids is None:
            return True
        return endpoint_id in self.scoped_endpoint_ids


def _parse_forwarded_ip_token(raw_token: str) -> str | None:
    cleaned = raw_token.strip().strip('"').strip("'")
    if not cleaned:
        return None
    if cleaned.startswith("["):
        end_bracket = cleaned.find("]")
        if end_bracket <= 1:
            return None
        candidate = cleaned[1:end_bracket]
    else:
        candidate = cleaned
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        if candidate.count(":") == 1:
            host_part, _, _port = candidate.partition(":")
            try:
                return str(ipaddress.ip_address(host_part))
            except ValueError:
                return None
        return None


def extract_client_ip(request: Request) -> str:
    """Resolve client IP, trusting forwarded headers strictly from a local loopback proxy."""
    if request.client is None or not request.client.host:
        return ""
    direct_ip = request.client.host.strip()
    if is_loopback_host(direct_ip):
        xff_values = request.headers.getlist("x-forwarded-for")
        if xff_values:
            combined = ",".join(xff_values)
            for part in reversed(combined.split(",")):
                parsed = _parse_forwarded_ip_token(part)
                if parsed is not None:
                    return parsed
        xri = request.headers.get("x-real-ip", "")
        if xri:
            parsed_real = _parse_forwarded_ip_token(xri)
            if parsed_real is not None:
                return parsed_real
    return direct_ip


async def authenticate_bearer(
    request: Request,
    *,
    config: AppConfig,
    token_repo: ApiTokenRepository,
    allowed_roles: Container[TokenRole],
) -> tuple[AuthPrincipal | None, JSONResponse | None]:
    """Authenticate Authorization: Bearer hst_... header and enforce allowed_roles."""
    auth_headers = request.headers.getlist("authorization")
    if len(auth_headers) > 1:
        return None, json_error(
            401,
            "ambiguous_authorization_header",
            "Multiple Authorization headers are not permitted",
            headers={"WWW-Authenticate": "Bearer"},
        )
    auth_header = auth_headers[0] if auth_headers else None
    if not auth_header:
        return None, json_error(
            401,
            "authentication_required",
            "Missing Authorization: Bearer <token> header",
            headers={"WWW-Authenticate": "Bearer"},
        )

    scheme, sep, raw_token = auth_header.strip().partition(" ")
    if not sep or scheme.lower() != "bearer" or not raw_token.strip():
        return None, json_error(
            401,
            "malformed_authorization_header",
            "Authorization header must use Bearer <token> format",
            headers={"WWW-Authenticate": "Bearer"},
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
        return None, json_error(
            401,
            "invalid_or_expired_token",
            "Bearer token is invalid, expired, or revoked",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if principal.role not in allowed_roles:
        return None, json_error(
            403,
            "insufficient_permissions",
            f"Role {principal.role!r} is not authorized for this operation",
        )

    return principal, None
