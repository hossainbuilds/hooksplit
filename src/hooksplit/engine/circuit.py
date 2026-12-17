"""Per-endpoint circuit breaker state machine."""

from __future__ import annotations

from hooksplit.storage.models import AttemptOutcome, CircuitState

DEFAULT_FAILURE_THRESHOLD = 10
DEFAULT_OPEN_COOLDOWN_MS = 60_000


def is_circuit_health_failure(outcome: AttemptOutcome, response_status: int | None) -> bool:
    """True when an attempt indicates downstream unavailability vs. payload rejection."""
    if outcome in {"timeout", "network_error"}:
        return True
    if outcome == "http_error" and response_status is not None:
        return response_status >= 500 or response_status in {408, 429}
    return False


def evaluate_circuit_transition(
    *,
    current_state: CircuitState,
    consecutive_failures: int,
    outcome: AttemptOutcome,
    response_status: int | None,
    now_ms: int,
    failure_threshold: int = DEFAULT_FAILURE_THRESHOLD,
    cooldown_ms: int = DEFAULT_OPEN_COOLDOWN_MS,
) -> tuple[CircuitState, int, int | None]:
    """Compute next (circuit_state, consecutive_failures, circuit_open_until_ms)."""
    if outcome == "success":
        return "closed", 0, None

    if not is_circuit_health_failure(outcome, response_status):
        return current_state, consecutive_failures, None

    next_failures = consecutive_failures + 1
    if current_state == "half_open" or next_failures >= failure_threshold:
        return "open", next_failures, now_ms + cooldown_ms

    return "closed", next_failures, None
