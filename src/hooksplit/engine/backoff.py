"""Exponential retry backoff with jitter and RFC 9110 Retry-After parsing."""

from __future__ import annotations

import secrets
from collections.abc import Callable
from datetime import UTC
from email.utils import parsedate_to_datetime

from hooksplit.network.safe_transport import DeliveryHttpResult

_BACKOFF_CEILINGS_MS: tuple[int, ...] = (
    5_000,
    15_000,
    45_000,
    120_000,
    300_000,
    900_000,
    2_700_000,
    7_200_000,
)
MAX_RETRY_DELAY_MS = 7_200_000
MIN_RETRY_DELAY_MS = 1_000


def _default_jitter_unit() -> float:
    return secrets.randbelow(10_001) / 10_000.0


def parse_retry_after_ms(
    header_value: str | None,
    *,
    now_ms: int,
    max_delay_ms: int = MAX_RETRY_DELAY_MS,
) -> int | None:
    """Parse HTTP Retry-After (delta-seconds or HTTP-date) into clamped milliseconds."""
    if not header_value:
        return None
    cleaned = header_value.strip()
    if not cleaned:
        return None

    if cleaned.isdigit():
        delay_ms = int(cleaned) * 1000
        return max(MIN_RETRY_DELAY_MS, min(delay_ms, max_delay_ms))

    try:
        parsed_dt = parsedate_to_datetime(cleaned)
    except (TypeError, ValueError):
        return None
    if parsed_dt.tzinfo is None:
        parsed_dt = parsed_dt.replace(tzinfo=UTC)
    target_ms = int(parsed_dt.timestamp() * 1000)
    delta_ms = target_ms - now_ms
    if delta_ms <= 0:
        return MIN_RETRY_DELAY_MS
    return max(MIN_RETRY_DELAY_MS, min(delta_ms, max_delay_ms))


def compute_retry_delay_ms(
    completed_attempts: int,
    *,
    now_ms: int,
    retry_after_header: str | None = None,
    jitter_unit: Callable[[], float] = _default_jitter_unit,
) -> int:
    """Calculate next retry delay in ms, honoring Retry-After or equal-jittered backoff."""
    explicit = parse_retry_after_ms(retry_after_header, now_ms=now_ms)
    if explicit is not None:
        return explicit

    idx = min(max(0, completed_attempts - 1), len(_BACKOFF_CEILINGS_MS) - 1)
    ceiling = _BACKOFF_CEILINGS_MS[idx]
    unit = min(1.0, max(0.0, jitter_unit()))
    delay = int(ceiling * (0.5 + (0.5 * unit)))
    return max(MIN_RETRY_DELAY_MS, min(delay, MAX_RETRY_DELAY_MS))


def classify_delivery_retry(
    result: DeliveryHttpResult,
    *,
    retry_on_4xx: bool,
) -> tuple[bool, str]:
    """Return (should_retry, terminal_or_error_reason) for a non-2xx delivery result."""
    if result.outcome == "ssrf_blocked":
        return False, "ssrf_blocked"
    if result.outcome in {"timeout", "network_error"}:
        return True, result.outcome

    status = result.response_status
    if status is None:
        return True, "unknown_network_failure"
    if 300 <= status < 400:
        return False, f"redirect_blocked_http_{status}"
    if status in {408, 425, 429} or status >= 500:
        return True, f"http_{status}"
    if 400 <= status < 500:
        if retry_on_4xx:
            return True, f"http_{status}"
        return False, f"terminal_http_{status}"
    return False, f"unexpected_http_{status}"
