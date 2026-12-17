"""Synchronizer CSRF token derivation and same-origin POST verification (T-12, INV-02)."""

from __future__ import annotations

import hashlib
import hmac
from urllib.parse import urlsplit

from starlette.requests import Request

from hooksplit.crypto import constant_time_equal
from hooksplit.ui.auth import UISession


def derive_csrf_token(session: UISession, *, purpose: str = "ui_mutation") -> str:
    """Derive a deterministic per-session HMAC-SHA256 CSRF token."""
    msg = f"{session.session_id}:{purpose}".encode()
    return hmac.new(
        session.csrf_secret.encode("utf-8"),
        msg,
        hashlib.sha256,
    ).hexdigest()


def verify_csrf_token(
    session: UISession,
    candidate: str | None,
    *,
    purpose: str = "ui_mutation",
) -> bool:
    """Constant-time verification of a submitted form or X-CSRF-Token value (INV-02)."""
    if not candidate:
        return False
    cleaned = candidate.strip()
    if len(cleaned) != 64:
        return False
    expected = derive_csrf_token(session, purpose=purpose)
    return constant_time_equal(expected, cleaned)


def verify_same_origin_post(request: Request) -> bool:
    """Reject cross-origin browser form submissions using Sec-Fetch-Site and Origin headers."""
    sec_fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
    if sec_fetch_site and sec_fetch_site not in {"same-origin", "none"}:
        return False

    origin = request.headers.get("origin", "").strip()
    if origin:
        if origin.lower() == "null":
            return False
        parsed_origin = urlsplit(origin)
        host_header = request.headers.get("host", "").strip().lower()
        if not parsed_origin.netloc or (
            host_header and parsed_origin.netloc.lower() != host_header
        ):
            return False

    return True
