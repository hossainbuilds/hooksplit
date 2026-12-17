"""Web Dashboard Argon2id/token login, IP rate limiting, and signed session cookies (INV-10)."""

from __future__ import annotations

import asyncio
import collections
import math
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import cast

from starlette.requests import Request

from hooksplit.api.auth import AuthPrincipal
from hooksplit.config import AppConfig
from hooksplit.crypto import (
    PasswordHasher,
    SecretBox,
    constant_time_equal,
    generate_id,
)
from hooksplit.exceptions import CryptoError
from hooksplit.storage import ApiTokenRepository, TokenRole

SESSION_COOKIE_NAME = "hooksplit_session"
DEFAULT_SESSION_TTL_SECONDS = 28_800  # 8 hours
DEFAULT_LOGIN_MAX_ATTEMPTS = 5
DEFAULT_LOGIN_WINDOW_SECONDS = 60.0
_MAX_TRACKED_LOGIN_IPS = 4096
_MAX_REVOKED_SESSIONS = 4096


def is_https_request(request: Request) -> bool:
    """Return True if the inbound UI request arrived over HTTPS directly or via reverse proxy."""
    if request.url.scheme.lower() == "https":
        return True
    forwarded_proto = request.headers.get("x-forwarded-proto", "")
    first_proto = forwarded_proto.split(",", 1)[0].strip().lower()
    return first_proto == "https"


class LoginRateLimiter:
    """Bounded per-IP sliding-window login rate limiter (default 5 attempts / 60s)."""

    def __init__(
        self,
        *,
        max_attempts: int = DEFAULT_LOGIN_MAX_ATTEMPTS,
        window_seconds: float = DEFAULT_LOGIN_WINDOW_SECONDS,
        max_tracked_ips: int = _MAX_TRACKED_LOGIN_IPS,
        clock_monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_attempts = max(1, max_attempts)
        self._window = max(1.0, window_seconds)
        self._max_ips = max(16, max_tracked_ips)
        self._clock = clock_monotonic
        self._attempts: collections.OrderedDict[str, collections.deque[float]] = (
            collections.OrderedDict()
        )

    def check_and_record(self, client_ip: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds) for a login submission from client_ip."""
        ip_key = client_ip.strip() or "unknown"
        now = self._clock()
        cutoff = now - self._window

        bucket = self._attempts.get(ip_key)
        if bucket is None:
            while len(self._attempts) >= self._max_ips:
                self._attempts.popitem(last=False)
            bucket = collections.deque()
            self._attempts[ip_key] = bucket
        else:
            self._attempts.move_to_end(ip_key)

        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= self._max_attempts:
            retry_after = max(1, math.ceil((bucket[0] + self._window) - now))
            return False, retry_after

        bucket.append(now)
        return True, 0

    def reset(self, client_ip: str) -> None:
        """Clear failed-attempt counter for client_ip upon successful authentication."""
        ip_key = client_ip.strip() or "unknown"
        self._attempts.pop(ip_key, None)


@dataclass(frozen=True, slots=True)
class UISession:
    """Authenticated Web Dashboard session decoded from Fernet-encrypted cookie."""

    session_id: str
    actor: str
    role: TokenRole
    csrf_secret: str = field(repr=False)
    issued_at_epoch: int
    expires_at_epoch: int
    scoped_endpoint_ids: tuple[str, ...] | None = None

    def can_access_endpoint(self, endpoint_id: str) -> bool:
        if self.scoped_endpoint_ids is None:
            return True
        return endpoint_id in self.scoped_endpoint_ids


class SessionManager:
    """Fernet-authenticated session cookie issuer, verifier, and bounded logout revoker."""

    def __init__(
        self,
        secret_box: SecretBox,
        *,
        ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS,
        clock_epoch: Callable[[], int] = lambda: int(time.time()),
        max_revoked: int = _MAX_REVOKED_SESSIONS,
    ) -> None:
        self._secret_box = secret_box
        self._ttl_seconds = max(60, ttl_seconds)
        self._clock_epoch = clock_epoch
        self._max_revoked = max(64, max_revoked)
        self._revoked: collections.OrderedDict[str, int] = collections.OrderedDict()

    @property
    def ttl_seconds(self) -> int:
        return self._ttl_seconds

    def create_session(
        self,
        principal: AuthPrincipal,
    ) -> tuple[UISession, str]:
        """Mint a UISession and its encrypted ASCII cookie value."""
        now_ep = self._clock_epoch()
        session = UISession(
            session_id=generate_id("ses", now_ms=now_ep * 1000),
            actor=principal.actor,
            role=principal.role,
            csrf_secret=secrets.token_urlsafe(32),
            issued_at_epoch=now_ep,
            expires_at_epoch=now_ep + self._ttl_seconds,
            scoped_endpoint_ids=principal.scoped_endpoint_ids,
        )
        payload = {
            "sid": session.session_id,
            "act": session.actor,
            "rol": session.role,
            "csrf": session.csrf_secret,
            "iat": session.issued_at_epoch,
            "exp": session.expires_at_epoch,
            "eps": list(session.scoped_endpoint_ids)
            if session.scoped_endpoint_ids is not None
            else None,
        }
        cookie_val = self._secret_box.encrypt_json(payload).decode("ascii")
        return session, cookie_val

    def verify_cookie(self, raw_cookie: str | None) -> UISession | None:
        """Decrypt and validate a hooksplit_session cookie value."""
        if not raw_cookie or len(raw_cookie) > 4096:
            return None
        try:
            data = self._secret_box.decrypt_json(raw_cookie.strip().encode("ascii"))
        except (CryptoError, UnicodeEncodeError):
            return None

        sid = data.get("sid")
        actor = data.get("act")
        role = data.get("rol")
        csrf_sec = data.get("csrf")
        iat = data.get("iat")
        exp = data.get("exp")
        eps = data.get("eps")

        if (
            not isinstance(sid, str)
            or not sid
            or not isinstance(actor, str)
            or not actor
            or role not in {"admin", "operator"}
            or not isinstance(csrf_sec, str)
            or len(csrf_sec) < 24
            or isinstance(iat, bool)
            or not isinstance(iat, int)
            or isinstance(exp, bool)
            or not isinstance(exp, int)
        ):
            return None

        if sid in self._revoked:
            return None

        now_ep = self._clock_epoch()
        if now_ep >= exp or iat > (now_ep + 60):
            return None

        scoped_ids: tuple[str, ...] | None = None
        if eps is not None:
            if not isinstance(eps, list) or not all(isinstance(x, str) for x in eps):
                return None
            scoped_ids = tuple(eps)

        return UISession(
            session_id=sid,
            actor=actor,
            role=cast(TokenRole, role),
            csrf_secret=csrf_sec,
            issued_at_epoch=iat,
            expires_at_epoch=exp,
            scoped_endpoint_ids=scoped_ids,
        )

    def revoke(self, session_id: str) -> None:
        """Invalidate a session ID immediately on logout."""
        if not session_id:
            return
        now_ep = self._clock_epoch()
        expired_keys = [k for k, exp_ts in self._revoked.items() if exp_ts <= now_ep]
        for k in expired_keys:
            self._revoked.pop(k, None)
        while len(self._revoked) >= self._max_revoked:
            self._revoked.popitem(last=False)
        self._revoked[session_id] = now_ep + self._ttl_seconds


async def authenticate_ui_credential(
    credential: str,
    *,
    config: AppConfig,
    token_repo: ApiTokenRepository,
    password_hasher: PasswordHasher,
) -> AuthPrincipal | None:
    """Verify an admin password (Argon2id) or admin/operator Bearer token (hst_...) off-loop."""
    candidate = credential.strip()
    if not candidate or len(candidate) > 512:
        return None

    def _verify_sync() -> AuthPrincipal | None:
        # 1. Check bootstrap admin token in constant time if configured
        if config.admin_token is not None and constant_time_equal(candidate, config.admin_token):
            return AuthPrincipal(
                actor="bootstrap_admin",
                role="admin",
                scoped_endpoint_ids=None,
            )

        # 2. Check database API tokens (admin or operator roles permitted in Web Dashboard)
        if candidate.startswith("hst_"):
            tok_rec = token_repo.authenticate(candidate)
            if tok_rec is not None and tok_rec.role in {"admin", "operator"}:
                return AuthPrincipal(
                    actor=tok_rec.id,
                    role=tok_rec.role,
                    scoped_endpoint_ids=tok_rec.scoped_endpoint_ids,
                )

        # 3. Check Argon2id admin password hash if configured
        if config.admin_password_hash is not None and password_hasher.verify_password(
            config.admin_password_hash, candidate
        ):
            return AuthPrincipal(
                actor="ui_admin",
                role="admin",
                scoped_endpoint_ids=None,
            )

        return None

    return await asyncio.to_thread(_verify_sync)
