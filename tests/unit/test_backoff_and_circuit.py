"""Unit tests for exponential backoff, Retry-After parsing, and circuit breaker transitions."""

from __future__ import annotations

from hooksplit.engine import (
    MAX_RETRY_DELAY_MS,
    classify_delivery_retry,
    compute_retry_delay_ms,
    evaluate_circuit_transition,
    parse_retry_after_ms,
)
from hooksplit.network import DeliveryHttpResult


def test_parse_retry_after_seconds_and_http_date() -> None:
    now_ms = 1_797_444_000_000  # 2026-12-16T18:00:00Z
    assert parse_retry_after_ms("15", now_ms=now_ms) == 15_000
    assert parse_retry_after_ms("0", now_ms=now_ms) == 1_000
    assert parse_retry_after_ms("999999", now_ms=now_ms) == MAX_RETRY_DELAY_MS
    assert parse_retry_after_ms("Wed, 16 Dec 2026 18:00:30 GMT", now_ms=now_ms) == 30_000
    assert parse_retry_after_ms("invalid-date", now_ms=now_ms) is None
    assert parse_retry_after_ms(None, now_ms=now_ms) is None


def test_compute_retry_delay_progression_and_jitter() -> None:
    now_ms = 1_797_444_000_000
    # Max jitter (1.0) hits exact schedule ceilings: 5s, 15s, 45s, 120s
    assert compute_retry_delay_ms(1, now_ms=now_ms, jitter_unit=lambda: 1.0) == 5_000
    assert compute_retry_delay_ms(2, now_ms=now_ms, jitter_unit=lambda: 1.0) == 15_000
    assert compute_retry_delay_ms(3, now_ms=now_ms, jitter_unit=lambda: 1.0) == 45_000
    # Min jitter (0.0) hits 50% of ceiling (never 0ms spin!)
    assert compute_retry_delay_ms(1, now_ms=now_ms, jitter_unit=lambda: 0.0) == 2_500
    # Explicit Retry-After overrides exponential schedule
    assert (
        compute_retry_delay_ms(1, now_ms=now_ms, retry_after_header="22", jitter_unit=lambda: 1.0)
        == 22_000
    )


def test_classify_delivery_retry_rules() -> None:
    assert classify_delivery_retry(
        DeliveryHttpResult(outcome="ssrf_blocked", duration_ms=1),
        retry_on_4xx=True,
    ) == (False, "ssrf_blocked")

    assert classify_delivery_retry(
        DeliveryHttpResult(outcome="timeout", duration_ms=5000),
        retry_on_4xx=False,
    ) == (True, "timeout")

    assert classify_delivery_retry(
        DeliveryHttpResult(outcome="http_error", duration_ms=10, response_status=302),
        retry_on_4xx=True,
    ) == (False, "redirect_blocked_http_302")

    assert classify_delivery_retry(
        DeliveryHttpResult(outcome="http_error", duration_ms=10, response_status=429),
        retry_on_4xx=False,
    ) == (True, "http_429")

    assert classify_delivery_retry(
        DeliveryHttpResult(outcome="http_error", duration_ms=10, response_status=503),
        retry_on_4xx=False,
    ) == (True, "http_503")

    assert classify_delivery_retry(
        DeliveryHttpResult(outcome="http_error", duration_ms=10, response_status=422),
        retry_on_4xx=False,
    ) == (False, "terminal_http_422")

    assert classify_delivery_retry(
        DeliveryHttpResult(outcome="http_error", duration_ms=10, response_status=422),
        retry_on_4xx=True,
    ) == (True, "http_422")


def test_circuit_breaker_state_transitions() -> None:
    now = 1_000_000
    # Client 400 error does not increment consecutive health failures
    assert evaluate_circuit_transition(
        current_state="closed",
        consecutive_failures=2,
        outcome="http_error",
        response_status=400,
        now_ms=now,
        failure_threshold=3,
    ) == ("closed", 2, None)

    # Reaching failure_threshold=3 on HTTP 502 opens circuit for cooldown_ms
    assert evaluate_circuit_transition(
        current_state="closed",
        consecutive_failures=2,
        outcome="http_error",
        response_status=502,
        now_ms=now,
        failure_threshold=3,
        cooldown_ms=60_000,
    ) == ("open", 3, now + 60_000)

    # Half-open probe failure immediately re-opens circuit
    assert evaluate_circuit_transition(
        current_state="half_open",
        consecutive_failures=3,
        outcome="timeout",
        response_status=None,
        now_ms=now + 60_000,
        failure_threshold=3,
        cooldown_ms=60_000,
    ) == ("open", 4, now + 120_000)

    # Half-open probe 2xx closes circuit and resets failure count
    assert evaluate_circuit_transition(
        current_state="half_open",
        consecutive_failures=3,
        outcome="success",
        response_status=200,
        now_ms=now + 60_000,
    ) == ("closed", 0, None)
