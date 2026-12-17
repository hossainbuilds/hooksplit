"""Local development WebSocket tap client forwarding mirrored webhooks to localhost (INV-05)."""

from __future__ import annotations

import base64
import binascii
import json
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, TextIO
from urllib.parse import quote, urlsplit, urlunsplit

import httpx
from websockets.asyncio.client import connect as ws_connect
from websockets.exceptions import ConnectionClosed

from hooksplit.exceptions import ConfigError, HookSplitError
from hooksplit.network import validate_loopback_only_url
from hooksplit.tap.filters import TapFilterSpec

_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)


@dataclass(frozen=True, slots=True)
class LocalForwardResult:
    """Outcome of forwarding one mirrored webhook frame to the developer's localhost server."""

    event_id: str
    endpoint_slug: str
    provider: str
    local_status: int | None
    duration_ms: int
    error_detail: str | None = None

    @property
    def ok(self) -> bool:
        return self.local_status is not None and 200 <= self.local_status < 300


def build_tap_ws_url(server_url: str, endpoints: Sequence[str] = ()) -> str:
    """Convert http(s)/ws(s) HookSplit base URL into the /api/v1/tap/stream WebSocket URL."""
    cleaned = server_url.strip().rstrip("/")
    parsed = urlsplit(cleaned)
    scheme_map = {
        "http": "ws",
        "https": "wss",
        "ws": "ws",
        "wss": "wss",
    }
    ws_scheme = scheme_map.get(parsed.scheme.lower())
    if ws_scheme is None or not parsed.netloc:
        raise ConfigError(
            f"Invalid HookSplit server URL {server_url!r}; expected http://, https://, ws://, or wss://"
        )

    base_path = parsed.path.rstrip("/")
    stream_path = (
        base_path if base_path.endswith("/api/v1/tap/stream") else f"{base_path}/api/v1/tap/stream"
    )
    slugs = [s.strip().lower() for s in endpoints if s.strip() and s.strip() != "*"]
    query = f"endpoints={quote(','.join(slugs), safe=',')}" if slugs else ""
    return urlunsplit((ws_scheme, parsed.netloc, stream_path, query, ""))


def build_tap_local_headers(
    raw_headers: Sequence[Sequence[str]],
    *,
    event_id: str,
    endpoint_slug: str,
    provider: str,
) -> list[tuple[str, str]]:
    """Build outbound headers for localhost tap delivery with X-HookSplit-Tap: true (INV-05)."""
    out: list[tuple[str, str]] = []
    for pair in raw_headers:
        if len(pair) != 2:
            continue
        k = str(pair[0]).strip()
        v = str(pair[1])
        if not k or k.lower() in _HOP_BY_HOP_HEADERS:
            continue
        if k.lower().startswith("x-hooksplit-"):
            continue
        out.append((k, v))

    out.extend(
        [
            ("X-HookSplit-Tap", "true"),
            ("X-HookSplit-Event-Id", event_id),
            ("X-HookSplit-Endpoint", endpoint_slug),
            ("X-HookSplit-Provider", provider),
        ]
    )
    return out


async def forward_tap_frame_to_local(
    frame: Mapping[str, Any],
    *,
    local_url: str,
    http_client: httpx.AsyncClient,
    timeout_ms: int = 5_000,
) -> LocalForwardResult:
    """Decode a tap event frame and deliver its exact raw bytes to a validated loopback URL."""
    validated_base = validate_loopback_only_url(local_url)
    event_id = str(frame.get("event_id", ""))
    endpoint_slug = str(frame.get("endpoint_slug", ""))
    provider = str(frame.get("provider", ""))
    method = str(frame.get("http_method", "POST")).upper()
    query_str = str(frame.get("query_string", ""))
    raw_b64 = str(frame.get("raw_body_b64", ""))

    try:
        raw_body = base64.b64decode(raw_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        return LocalForwardResult(
            event_id=event_id,
            endpoint_slug=endpoint_slug,
            provider=provider,
            local_status=None,
            duration_ms=0,
            error_detail=f"Invalid raw_body_b64 in tap frame: {exc}",
        )

    raw_hdrs = frame.get("headers")
    hdr_seq: Sequence[Sequence[str]] = raw_hdrs if isinstance(raw_hdrs, list) else ()
    headers = build_tap_local_headers(
        hdr_seq,
        event_id=event_id,
        endpoint_slug=endpoint_slug,
        provider=provider,
    )
    target = (
        f"{validated_base}{'&' if '?' in validated_base else '?'}{query_str}"
        if query_str
        else validated_base
    )

    started = time.perf_counter()
    try:
        resp = await http_client.request(
            method=method,
            url=target,
            headers=headers,
            content=raw_body,
            timeout=max(0.2, timeout_ms / 1000.0),
            follow_redirects=False,
        )
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return LocalForwardResult(
            event_id=event_id,
            endpoint_slug=endpoint_slug,
            provider=provider,
            local_status=resp.status_code,
            duration_ms=elapsed_ms,
        )
    except (httpx.HTTPError, OSError) as exc:
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return LocalForwardResult(
            event_id=event_id,
            endpoint_slug=endpoint_slug,
            provider=provider,
            local_status=None,
            duration_ms=elapsed_ms,
            error_detail=str(exc) or exc.__class__.__name__,
        )


async def run_tap_session(
    *,
    server_url: str,
    bearer_token: str,
    local_url: str,
    filter_spec: TapFilterSpec,
    stdout: TextIO,
    timeout_ms: int = 5_000,
    max_events: int | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> list[LocalForwardResult]:
    """Connect to HookSplit WSS tap stream and mirror matching events to localhost."""
    if not bearer_token.strip():
        raise ConfigError("Tap session requires a non-empty Bearer token (HOOKSPLIT_TOKEN)")
    validated_local = validate_loopback_only_url(local_url)
    ws_url = build_tap_ws_url(server_url, sorted(filter_spec.endpoint_slugs))

    owns_http = http_client is None
    client = http_client if http_client is not None else httpx.AsyncClient()
    results: list[LocalForwardResult] = []

    try:
        async with ws_connect(
            ws_url,
            additional_headers={"Authorization": f"Bearer {bearer_token.strip()}"},
            max_size=10 * 1024 * 1024,
        ) as ws:
            try:
                first_raw = await ws.recv()
            except ConnectionClosed as exc:
                close_code = exc.rcvd.code if exc.rcvd else "closed"
                close_reason = exc.rcvd.reason if exc.rcvd else str(exc)
                raise HookSplitError(
                    f"Tap stream rejected by server (code={close_code}): {close_reason}"
                ) from exc

            first_msg = json.loads(
                first_raw.decode("utf-8") if isinstance(first_raw, bytes) else first_raw
            )
            if first_msg.get("type") != "ready":
                raise HookSplitError(f"Unexpected tap handshake frame: {first_msg!r}")

            if filter_spec.header_filters or filter_spec.json_path_equals:
                await ws.send(
                    json.dumps(
                        {
                            "type": "subscribe",
                            **filter_spec.to_wire_summary(),
                        }
                    )
                )
                while True:
                    try:
                        ack_raw = await ws.recv()
                    except ConnectionClosed as exc:
                        c_code = exc.rcvd.code if exc.rcvd else "closed"
                        c_reason = exc.rcvd.reason if exc.rcvd else str(exc)
                        raise HookSplitError(
                            f"Tap filter rejected by server (code={c_code}): {c_reason}"
                        ) from exc
                    ack_obj = json.loads(
                        ack_raw.decode("utf-8") if isinstance(ack_raw, bytes) else ack_raw
                    )
                    if isinstance(ack_obj, dict) and ack_obj.get("type") == "subscribed":
                        break

            slug_label = (
                ",".join(sorted(filter_spec.endpoint_slugs)) if filter_spec.endpoint_slugs else "*"
            )
            stdout.write(f"Tapping [{slug_label}] -> {validated_local}\n")
            stdout.flush()

            while max_events is None or len(results) < max_events:
                try:
                    raw_msg = await ws.recv()
                except ConnectionClosed as exc:
                    if exc.rcvd and exc.rcvd.code not in {1000, 1001}:
                        raise HookSplitError(
                            f"Tap connection closed (code={exc.rcvd.code}): {exc.rcvd.reason}"
                        ) from exc
                    break

                frame = json.loads(
                    raw_msg.decode("utf-8") if isinstance(raw_msg, bytes) else raw_msg
                )
                if not isinstance(frame, dict):
                    continue

                f_type = frame.get("type")
                if f_type == "subscribed":
                    continue
                if f_type == "warning":
                    stdout.write(
                        f"[WARN] Server dropped {frame.get('dropped_count', 0)} tap frame(s) "
                        "(slow consumer backpressure)\n"
                    )
                    stdout.flush()
                    continue
                if f_type != "event":
                    continue

                fwd = await forward_tap_frame_to_local(
                    frame,
                    local_url=validated_local,
                    http_client=client,
                    timeout_ms=timeout_ms,
                )
                results.append(fwd)
                status_str = (
                    str(fwd.local_status)
                    if fwd.local_status is not None
                    else f"ERR ({fwd.error_detail})"
                )
                stdout.write(
                    f"[TAP] {fwd.event_id} {fwd.endpoint_slug} ({fwd.provider}) -> "
                    f"{status_str} [{fwd.duration_ms}ms]\n"
                )
                stdout.flush()

                await ws.send(
                    json.dumps(
                        {
                            "type": "local_result",
                            "event_id": fwd.event_id,
                            "local_status": fwd.local_status or 0,
                            "duration_ms": fwd.duration_ms,
                        }
                    )
                )
    finally:
        if owns_http:
            await client.aclose()

    return results
