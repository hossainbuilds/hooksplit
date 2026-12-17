"""Bounded per-endpoint token-bucket inbound rate limiter (INV-12)."""

from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(slots=True)
class _Bucket:
    tokens: float
    last_refill: float


class EndpointRateLimiter:
    """Thread-safe LRU-bounded token-bucket rate limiter keyed by endpoint ID."""

    def __init__(
        self,
        *,
        max_buckets: int = 2048,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_buckets < 16:
            raise ValueError("max_buckets must be >= 16")
        self._max_buckets = max_buckets
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, _Bucket] = OrderedDict()

    def allow(self, endpoint_id: str, rate_limit_rps: int) -> tuple[bool, int]:
        """Consume 1 token if available; return (allowed, retry_after_seconds)."""
        rate = float(max(1, rate_limit_rps))
        capacity = rate
        now = self._clock()

        with self._lock:
            bucket = self._buckets.get(endpoint_id)
            if bucket is None:
                if len(self._buckets) >= self._max_buckets:
                    self._buckets.popitem(last=False)
                self._buckets[endpoint_id] = _Bucket(tokens=capacity - 1.0, last_refill=now)
                return True, 0

            self._buckets.move_to_end(endpoint_id)
            elapsed = max(0.0, now - bucket.last_refill)
            bucket.tokens = min(capacity, bucket.tokens + (elapsed * rate))
            bucket.last_refill = now

            if bucket.tokens >= 1.0:
                bucket.tokens -= 1.0
                return True, 0

            deficit = 1.0 - bucket.tokens
            retry_after = max(1, math.ceil(deficit / rate))
            return False, retry_after
