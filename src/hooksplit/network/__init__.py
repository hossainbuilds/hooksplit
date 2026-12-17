"""SSRF-safe outbound networking package for HookSplit."""

from __future__ import annotations

from hooksplit.network.safe_transport import (
    MAX_RESPONSE_EXCERPT_BYTES,
    DeliveryHttpResult,
    SafeAsyncHTTPTransport,
    SafeDeliveryClient,
    SafeNetworkBackend,
    build_outbound_headers,
)
from hooksplit.network.ssrf import (
    AsyncDNSResolver,
    PrivateTargetPolicy,
    default_async_dns_resolver,
    is_forbidden_target_ip,
    validate_loopback_only_url,
    validate_outbound_url_syntax,
    validate_resolved_ips,
)

__all__ = [
    "MAX_RESPONSE_EXCERPT_BYTES",
    "AsyncDNSResolver",
    "DeliveryHttpResult",
    "PrivateTargetPolicy",
    "SafeAsyncHTTPTransport",
    "SafeDeliveryClient",
    "SafeNetworkBackend",
    "build_outbound_headers",
    "default_async_dns_resolver",
    "is_forbidden_target_ip",
    "validate_loopback_only_url",
    "validate_outbound_url_syntax",
    "validate_resolved_ips",
]
