"""Single-resolution SSRF-guarded httpcore/httpx network backend and delivery client (INV-04)."""

from __future__ import annotations

import hashlib
import hmac
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

import httpcore
import httpx
from httpcore._backends.auto import AutoBackend
from httpcore._backends.base import SOCKET_OPTION, AsyncNetworkBackend, AsyncNetworkStream

from hooksplit.exceptions import SSRFBlockedError
from hooksplit.network.ssrf import (
    AsyncDNSResolver,
    PrivateTargetPolicy,
    default_async_dns_resolver,
    validate_loopback_only_url,
    validate_outbound_url_syntax,
    validate_resolved_ips,
)
from hooksplit.storage.models import AttemptOutcome

MAX_RESPONSE_EXCERPT_BYTES = 65_536
_DEFAULT_POOL_LIMITS = httpx.Limits(max_connections=100, max_keepalive_connections=20)

_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "content-length",
        "host",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)


class SafeNetworkBackend(AsyncNetworkBackend):
    """Custom httpcore backend that resolves DNS once and binds directly to validated IP literals.

    Eliminates TOCTOU DNS rebinding (T-02) while preserving httpcore's TLS SNI and Host header
    handling on the higher HTTP connection layer.
    """

    def __init__(
        self,
        *,
        policy: PrivateTargetPolicy,
        resolver: AsyncDNSResolver = default_async_dns_resolver,
        inner_backend: AsyncNetworkBackend | None = None,
    ) -> None:
        self._policy = policy
        self._resolver = resolver
        self._inner: AsyncNetworkBackend = (
            inner_backend if inner_backend is not None else AutoBackend()
        )

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[SOCKET_OPTION] | None = None,
    ) -> AsyncNetworkStream:
        if not (1 <= port <= 65535):
            raise SSRFBlockedError(f"Blocked invalid destination port {port}")

        try:
            raw_ips = await self._resolver(host, port)
        except OSError as exc:
            raise httpcore.ConnectError(str(exc)) from exc
        validated_ips = validate_resolved_ips(
            raw_ips,
            host=host,
            port=port,
            policy=self._policy,
        )

        last_exc: Exception | None = None
        for addr in validated_ips:
            try:
                return await self._inner.connect_tcp(
                    str(addr),
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:
                if isinstance(exc, SSRFBlockedError):
                    raise
                last_exc = exc

        assert last_exc is not None
        raise last_exc

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[SOCKET_OPTION] | None = None,
    ) -> AsyncNetworkStream:
        _ = (path, timeout, socket_options)
        raise SSRFBlockedError("Unix domain socket outbound targets are forbidden")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class SafeAsyncHTTPTransport(httpx.AsyncHTTPTransport):
    """httpx transport wiring httpcore.AsyncConnectionPool to SafeNetworkBackend."""

    def __init__(
        self,
        *,
        policy: PrivateTargetPolicy,
        resolver: AsyncDNSResolver = default_async_dns_resolver,
        inner_backend: AsyncNetworkBackend | None = None,
        limits: httpx.Limits = _DEFAULT_POOL_LIMITS,
    ) -> None:
        super().__init__(verify=True, trust_env=False, limits=limits)
        ssl_context = httpx.create_ssl_context(verify=True, trust_env=False)
        safe_backend = SafeNetworkBackend(
            policy=policy,
            resolver=resolver,
            inner_backend=inner_backend,
        )
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context,
            max_connections=limits.max_connections,
            max_keepalive_connections=limits.max_keepalive_connections,
            keepalive_expiry=limits.keepalive_expiry,
            http1=True,
            http2=False,
            retries=0,
            network_backend=safe_backend,
        )


@dataclass(frozen=True, slots=True)
class DeliveryHttpResult:
    """Outcome of a single outbound HTTP webhook delivery attempt."""

    outcome: AttemptOutcome
    duration_ms: int
    response_status: int | None = None
    response_headers: tuple[tuple[str, str], ...] | None = None
    response_body_excerpt: bytes | None = None
    retry_after_header: str | None = None
    error_detail: str | None = None

    @property
    def is_2xx(self) -> bool:
        return self.response_status is not None and 200 <= self.response_status < 300


def build_outbound_headers(
    inbound_headers: Sequence[tuple[str, str]],
    *,
    event_id: str,
    provider: str,
    attempt_number: int,
    raw_body: bytes,
    is_replay: bool = False,
    downstream_signing_secret: str | None = None,
    telegram_secret_token: str | None = None,
    now_epoch: int | None = None,
) -> list[tuple[str, str]]:
    """Filter hop-by-hop headers and attach HookSplit delivery metadata & optional HMAC."""
    forwarded: list[tuple[str, str]] = []
    has_user_agent = False
    for name, value in inbound_headers:
        lower = name.strip().lower()
        if lower in _HOP_BY_HOP_HEADERS or lower.startswith("x-hooksplit-"):
            continue
        if telegram_secret_token and lower == "x-telegram-bot-api-secret-token":
            continue
        if value == "[REDACTED]":
            continue
        if lower == "user-agent":
            has_user_agent = True
        forwarded.append((name, value))

    if telegram_secret_token:
        forwarded.append(("X-Telegram-Bot-Api-Secret-Token", telegram_secret_token))

    if not has_user_agent:
        forwarded.append(("User-Agent", "HookSplit/0.1.0"))
    forwarded.append(("X-HookSplit-Event-Id", event_id))
    forwarded.append(("X-HookSplit-Provider", provider))
    forwarded.append(("X-HookSplit-Delivery-Attempt", str(attempt_number)))
    if is_replay:
        forwarded.append(("X-HookSplit-Replay", "true"))

    if downstream_signing_secret:
        ts = int(time.time()) if now_epoch is None else now_epoch
        mac = hmac.new(
            downstream_signing_secret.encode("utf-8"),
            f"{ts}.".encode("ascii") + raw_body,
            hashlib.sha256,
        ).hexdigest()
        forwarded.append(("X-HookSplit-Signature", f"t={ts},v1={mac}"))

    return forwarded


class SafeDeliveryClient:
    """SSRF-guarded, non-redirect-following, 64 KiB response-bounded webhook delivery client."""

    def __init__(
        self,
        *,
        policy: PrivateTargetPolicy,
        resolver: AsyncDNSResolver = default_async_dns_resolver,
        transport_override: httpx.AsyncBaseTransport | None = None,
        local_transport_override: httpx.AsyncBaseTransport | None = None,
        max_response_bytes: int = MAX_RESPONSE_EXCERPT_BYTES,
    ) -> None:
        self._max_response_bytes = max_response_bytes
        prod_transport = (
            transport_override
            if transport_override is not None
            else SafeAsyncHTTPTransport(policy=policy, resolver=resolver)
        )
        self._prod_client = httpx.AsyncClient(
            transport=prod_transport,
            follow_redirects=False,
            trust_env=False,
        )
        local_transport = (
            local_transport_override
            if local_transport_override is not None
            else httpx.AsyncHTTPTransport(verify=False, trust_env=False)
        )
        self._local_client = httpx.AsyncClient(
            transport=local_transport,
            follow_redirects=False,
            trust_env=False,
        )

    async def aclose(self) -> None:
        await self._prod_client.aclose()
        await self._local_client.aclose()

    async def deliver(
        self,
        *,
        method: str,
        target_url: str,
        headers: Sequence[tuple[str, str]],
        raw_body: bytes,
        timeout_ms: int,
        allow_loopback_local_replay: bool = False,
    ) -> DeliveryHttpResult:
        """Send raw_body to target_url with strict SSRF, timeout, redirect, and size bounds."""
        start_ns = time.perf_counter_ns()
        try:
            if allow_loopback_local_replay:
                validated_url = validate_loopback_only_url(target_url)
                client = self._local_client
            else:
                validate_outbound_url_syntax(target_url)
                validated_url = target_url.strip()
                client = self._prod_client
        except SSRFBlockedError as exc:
            elapsed = max(0, (time.perf_counter_ns() - start_ns) // 1_000_000)
            return DeliveryHttpResult(
                outcome="ssrf_blocked",
                duration_ms=elapsed,
                error_detail=str(exc),
            )

        timeout_sec = max(0.2, timeout_ms / 1000.0)
        timeout_cfg = httpx.Timeout(timeout_sec, connect=min(5.0, timeout_sec))

        try:
            req = client.build_request(
                method=method.upper(),
                url=validated_url,
                headers=headers,
                content=raw_body,
                timeout=timeout_cfg,
            )
            resp = await client.send(req, stream=True, follow_redirects=False)
            try:
                excerpt = bytearray()
                if resp.is_stream_consumed:
                    excerpt.extend(resp.content[: self._max_response_bytes])
                else:
                    async for chunk in resp.aiter_raw():
                        if not chunk:
                            continue
                        remaining = self._max_response_bytes - len(excerpt)
                        if remaining <= 0:
                            break
                        excerpt.extend(chunk[:remaining])
                        if len(excerpt) >= self._max_response_bytes:
                            break
            finally:
                await resp.aclose()
        except SSRFBlockedError as exc:
            elapsed = max(0, (time.perf_counter_ns() - start_ns) // 1_000_000)
            return DeliveryHttpResult(
                outcome="ssrf_blocked",
                duration_ms=elapsed,
                error_detail=str(exc),
            )
        except httpx.TimeoutException as exc:
            elapsed = max(0, (time.perf_counter_ns() - start_ns) // 1_000_000)
            return DeliveryHttpResult(
                outcome="timeout",
                duration_ms=elapsed,
                error_detail=f"Downstream timeout after {timeout_ms}ms: {exc}",
            )
        except (httpx.HTTPError, OSError) as exc:
            elapsed = max(0, (time.perf_counter_ns() - start_ns) // 1_000_000)
            return DeliveryHttpResult(
                outcome="network_error",
                duration_ms=elapsed,
                error_detail=f"Network error: {exc}",
            )

        elapsed = max(0, (time.perf_counter_ns() - start_ns) // 1_000_000)
        resp_headers = tuple((k, v) for k, v in resp.headers.multi_items())
        retry_after = resp.headers.get("retry-after")
        is_ok = 200 <= resp.status_code < 300
        return DeliveryHttpResult(
            outcome="success" if is_ok else "http_error",
            duration_ms=elapsed,
            response_status=resp.status_code,
            response_headers=resp_headers,
            response_body_excerpt=bytes(excerpt),
            retry_after_header=retry_after,
            error_detail=None if is_ok else f"Downstream returned HTTP {resp.status_code}",
        )
