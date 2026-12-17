"""Adversarial security tests for SSRF, DNS rebinding, IPv6 mapping, redirects & response bombs."""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterable

import httpx
import pytest
from httpcore._backends.base import SOCKET_OPTION, AsyncNetworkBackend, AsyncNetworkStream

from hooksplit.exceptions import SSRFBlockedError
from hooksplit.network import (
    MAX_RESPONSE_EXCERPT_BYTES,
    PrivateTargetPolicy,
    SafeDeliveryClient,
    SafeNetworkBackend,
    validate_loopback_only_url,
    validate_outbound_url_syntax,
    validate_resolved_ips,
)


class _RecordingBackend(AsyncNetworkBackend):
    """Spy backend recording exact host/IP strings passed to connect_tcp."""

    def __init__(self) -> None:
        self.connect_calls: list[tuple[str, int]] = []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[SOCKET_OPTION] | None = None,
    ) -> AsyncNetworkStream:
        _ = (timeout, local_address, socket_options)
        self.connect_calls.append((host, port))
        return AsyncNetworkStream()

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[SOCKET_OPTION] | None = None,
    ) -> AsyncNetworkStream:
        _ = (path, timeout, socket_options)
        raise AssertionError("Should never reach inner connect_unix_socket")

    async def sleep(self, seconds: float) -> None:
        _ = seconds


@pytest.mark.parametrize(
    "blocked_ip",
    [
        # IPv4 private, loopback, metadata, CGNAT,unspecified, multicast, reserved (T-01)
        "127.0.0.1",
        "127.25.30.40",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "100.127.255.254",
        "0.0.0.0",
        "198.18.0.1",
        "224.0.0.1",
        "240.0.0.1",
        # IPv6 loopback, link-local, unique-local, cloud metadata, mapped IPv4, 6to4 (T-03)
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "fd12:3456:789a::1",
        "fd00:ec2::254",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.5",
        "::ffff:100.64.1.1",
        "2002:7f00:0001::",
        "ff02::1",
    ],
)
def test_ssrf_blocks_all_non_public_ipv4_and_ipv6_ranges(blocked_ip: str) -> None:
    policy = PrivateTargetPolicy()
    with pytest.raises(SSRFBlockedError):
        validate_resolved_ips([blocked_ip], host="target.example", port=443, policy=policy)


def test_public_global_ips_permitted() -> None:
    policy = PrivateTargetPolicy()
    res = validate_resolved_ips(
        ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"],
        host="example.com",
        port=443,
        policy=policy,
    )
    assert len(res) == 2


@pytest.mark.asyncio()
async def test_dns_rebinding_single_resolution_and_split_record_defense() -> None:
    """Verify T-02: DNS is resolved once per connect_tcp and connects directly to validated IP."""
    spy = _RecordingBackend()
    calls = 0

    async def _rebinding_resolver(_host: str, _port: int) -> list[str]:
        nonlocal calls
        calls += 1
        # If connect_tcp or inner backend ever resolved a second time, it would hit 127.0.0.1
        return ["93.184.216.34"] if calls == 1 else ["127.0.0.1"]

    backend = SafeNetworkBackend(
        policy=PrivateTargetPolicy(),
        resolver=_rebinding_resolver,
        inner_backend=spy,
    )
    await backend.connect_tcp("rebind.attacker.example", 443)
    assert calls == 1
    assert spy.connect_calls == [("93.184.216.34", 443)]

    # Multi-record response containing BOTH public and metadata IP fails closed before connect
    spy_split = _RecordingBackend()

    async def _split_resolver(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34", "169.254.169.254"]

    split_backend = SafeNetworkBackend(
        policy=PrivateTargetPolicy(),
        resolver=_split_resolver,
        inner_backend=spy_split,
    )
    with pytest.raises(SSRFBlockedError, match=r"169\.254\.169\.254"):
        await split_backend.connect_tcp("split.attacker.example", 80)
    assert spy_split.connect_calls == []

    # Unix domain sockets blocked unconditionally
    with pytest.raises(SSRFBlockedError, match="Unix domain socket"):
        await split_backend.connect_unix_socket("/var/run/docker.sock")

    # DNS resolution failure (NXDOMAIN) converts cleanly to network_error (never crashes worker)
    async def _nxdomain_resolver(_host: str, _port: int) -> list[str]:
        raise OSError("DNS NXDOMAIN simulated")

    nx_client = SafeDeliveryClient(
        policy=PrivateTargetPolicy(),
        resolver=_nxdomain_resolver,
    )
    try:
        nx_res = await nx_client.deliver(
            method="POST",
            target_url="https://nonexistent.invalid/webhook",
            headers=[],
            raw_body=b"{}",
            timeout_ms=2000,
        )
        assert nx_res.outcome == "network_error"
    finally:
        await nx_client.aclose()


def test_private_target_policy_scoped_allowlist() -> None:
    policy = PrivateTargetPolicy.from_entries(["bot-internal:8000", "172.18.0.0/16", "[::1]:19000"])
    # Allowed internal Docker CIDR & exact host:port
    assert len(validate_resolved_ips(["172.18.0.12"], host="worker", port=80, policy=policy)) == 1
    assert (
        len(validate_resolved_ips(["10.0.0.5"], host="bot-internal", port=8000, policy=policy)) == 1
    )
    assert len(validate_resolved_ips(["::1"], host="::1", port=19000, policy=policy)) == 1

    # Wrong port on bot-internal or [::1] still blocked!
    with pytest.raises(SSRFBlockedError):
        validate_resolved_ips(["10.0.0.5"], host="bot-internal", port=6379, policy=policy)
    with pytest.raises(SSRFBlockedError):
        validate_resolved_ips(["::1"], host="::1", port=6379, policy=policy)
    # Cloud metadata IP remains blocked!
    with pytest.raises(SSRFBlockedError):
        validate_resolved_ips(["169.254.169.254"], host="metadata", port=80, policy=policy)


def test_url_syntax_and_loopback_replay_validators() -> None:
    assert validate_outbound_url_syntax("https://hooks.example.com/in") == (
        "https",
        "hooks.example.com",
        443,
    )
    for bad_url in [
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "https://user:secret@example.com/hook",
        "https:///no-host",
    ]:
        with pytest.raises(SSRFBlockedError):
            validate_outbound_url_syntax(bad_url)

    assert validate_loopback_only_url("http://127.0.0.1:8000/webhook") == (
        "http://127.0.0.1:8000/webhook"
    )
    assert validate_loopback_only_url("http://localhost:3000/hook") == (
        "http://localhost:3000/hook"
    )
    assert validate_loopback_only_url("http://[::1]:9000/hook") == "http://[::1]:9000/hook"

    for bad_local in [
        "https://127.0.0.1:8000/hook",
        "http://0.0.0.0:8000/hook",
        "http://192.168.1.5:8000/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://attacker.example:8000/hook",
    ]:
        with pytest.raises(SSRFBlockedError):
            validate_loopback_only_url(bad_local)


@pytest.mark.asyncio()
async def test_redirect_ssrf_blocked_and_response_bomb_truncated() -> None:
    """Verify T-04 (302 redirect not followed) and T-18 (10 MiB response truncated to 64 KiB)."""
    redirect_followed = False

    class _StreamBomb(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            # Yield 20 x 16 KiB = 320 KiB; client must stop reading at 64 KiB
            for _ in range(20):
                yield b"R" * 16_384

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal redirect_followed
        if request.url.host == "169.254.169.254":
            redirect_followed = True
            return httpx.Response(200, content=b"IAM_SECRET_CREDENTIALS")
        if request.url.path == "/redirect":
            return httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
                content=b"redirecting",
            )
        return httpx.Response(200, stream=_StreamBomb())

    client = SafeDeliveryClient(
        policy=PrivateTargetPolicy(),
        transport_override=httpx.MockTransport(_handler),
    )
    try:
        redir_res = await client.deliver(
            method="POST",
            target_url="https://public.example/redirect",
            headers=[("Content-Type", "application/json")],
            raw_body=b"{}",
            timeout_ms=5000,
        )
        assert redir_res.response_status == 302
        assert redir_res.outcome == "http_error"
        assert redirect_followed is False

        bomb_res = await client.deliver(
            method="POST",
            target_url="https://public.example/bomb",
            headers=[("Content-Type", "application/json")],
            raw_body=b"{}",
            timeout_ms=5000,
        )
        assert bomb_res.outcome == "success"
        assert bomb_res.response_body_excerpt is not None
        assert len(bomb_res.response_body_excerpt) == MAX_RESPONSE_EXCERPT_BYTES
    finally:
        await client.aclose()
