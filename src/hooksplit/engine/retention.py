"""Periodic background TTL retention pruning task (INV-12)."""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Callable

from hooksplit.storage import EventRepository, PruneStats


class RetentionWorker:
    """Background task periodically pruning expired events in bounded batches."""

    def __init__(
        self,
        *,
        event_repo: EventRepository,
        retention_days: int,
        dlq_retention_days: int,
        interval_seconds: float = 3600.0,
        clock_ms: Callable[[], int] = lambda: int(time.time() * 1000),
    ) -> None:
        self._event_repo = event_repo
        self._retention_days = retention_days
        self._dlq_retention_days = dlq_retention_days
        self._interval_seconds = interval_seconds
        self._clock_ms = clock_ms
        self._stop_event = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    def start(self) -> None:
        if self._task is None:
            self._stop_event.clear()
            self._task = asyncio.create_task(self._run_loop(), name="hooksplit-retention-worker")

    async def stop(self) -> None:
        self._stop_event.set()
        if self._task is not None:
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    async def run_once(self) -> PruneStats:
        now_ms = self._clock_ms()
        std_cutoff = now_ms - (self._retention_days * 86_400_000)
        dlq_cutoff = now_ms - (self._dlq_retention_days * 86_400_000)
        audit_retention_days = max(self._dlq_retention_days, 90)
        audit_cutoff = now_ms - (audit_retention_days * 86_400_000)
        return await asyncio.to_thread(
            lambda: self._event_repo.prune(
                standard_cutoff_ms=std_cutoff,
                dlq_cutoff_ms=dlq_cutoff,
                audit_cutoff_ms=audit_cutoff,
                dry_run=False,
            )
        )

    async def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self._interval_seconds)
                return
            except TimeoutError:
                with contextlib.suppress(Exception):
                    await self.run_once()
