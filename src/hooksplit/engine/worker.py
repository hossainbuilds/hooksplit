"""Asynchronous background webhook delivery, retry, circuit-breaker, and DLQ worker."""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Callable

from hooksplit.crypto import generate_id
from hooksplit.engine.backoff import classify_delivery_retry, compute_retry_delay_ms
from hooksplit.engine.circuit import (
    DEFAULT_FAILURE_THRESHOLD,
    DEFAULT_OPEN_COOLDOWN_MS,
    evaluate_circuit_transition,
)
from hooksplit.exceptions import NotFoundError
from hooksplit.network import DeliveryHttpResult, SafeDeliveryClient, build_outbound_headers
from hooksplit.storage import (
    AttemptKind,
    DeliveryAttemptInput,
    DeliveryAttemptRecord,
    EndpointRepository,
    EndpointWithSecrets,
    EventRecord,
    EventRepository,
    EventStatus,
)


class DeliveryWorker:
    """Background delivery scheduler processing queued and retry_scheduled events."""

    def __init__(
        self,
        *,
        endpoint_repo: EndpointRepository,
        event_repo: EventRepository,
        delivery_client: SafeDeliveryClient,
        poll_interval_seconds: float = 0.5,
        batch_size: int = 25,
        failure_threshold: int = DEFAULT_FAILURE_THRESHOLD,
        circuit_cooldown_ms: int = DEFAULT_OPEN_COOLDOWN_MS,
        clock_ms: Callable[[], int] = lambda: int(time.time() * 1000),
    ) -> None:
        self._endpoint_repo = endpoint_repo
        self._event_repo = event_repo
        self._delivery_client = delivery_client
        self._poll_interval = poll_interval_seconds
        self._batch_size = batch_size
        self._failure_threshold = failure_threshold
        self._circuit_cooldown_ms = circuit_cooldown_ms
        self._clock_ms = clock_ms
        self._worker_id = generate_id("wrk")
        self._wake_event = asyncio.Event()
        self._semaphores: dict[str, tuple[int, asyncio.Semaphore]] = {}
        self._task: asyncio.Task[None] | None = None
        self._stopping: bool = False

    def notify(self) -> None:
        """Wake the background delivery loop immediately after event ingestion or replay."""
        self._wake_event.set()

    def start(self) -> None:
        if self._task is None:
            self._stopping = False
            self._task = asyncio.create_task(self._run_loop(), name="hooksplit-delivery-worker")

    async def stop(self) -> None:
        self._stopping = True
        self._wake_event.set()
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    def _get_semaphore(self, endpoint_id: str, limit: int) -> asyncio.Semaphore:
        cached = self._semaphores.get(endpoint_id)
        if cached is None or cached[0] != limit:
            sem = asyncio.Semaphore(max(1, limit))
            self._semaphores[endpoint_id] = (limit, sem)
            return sem
        return cached[1]

    async def _run_loop(self) -> None:
        while not self._stopping:
            processed = await self.run_once()
            if processed > 0:
                continue
            self._wake_event.clear()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake_event.wait(), timeout=self._poll_interval)

    async def run_once(self) -> int:
        """Recover stale leases, claim due events, and execute one delivery batch."""
        now_ms = self._clock_ms()
        await asyncio.to_thread(lambda: self._event_repo.recover_stale_leases(now_ms=now_ms))

        claimed = await asyncio.to_thread(
            lambda: self._event_repo.claim_due_events(
                worker_id=self._worker_id,
                limit=self._batch_size,
                lease_duration_ms=45_000,
                now_ms=now_ms,
            )
        )
        if not claimed:
            return 0

        # Group by endpoint to enforce half-open single-probe discipline & concurrency limits.
        endpoints_by_id: dict[str, EndpointWithSecrets] = {}
        all_eps = await asyncio.to_thread(self._endpoint_repo.list_all)
        slug_by_id = {ep.id: ep.slug for ep in all_eps}

        tasks: list[asyncio.Task[None]] = []
        half_open_probed: set[str] = set()

        for event in claimed:
            slug = slug_by_id.get(event.endpoint_id)
            if slug is None:
                continue
            bundle = endpoints_by_id.get(event.endpoint_id)
            if bundle is None:
                try:
                    bundle = await asyncio.to_thread(
                        self._endpoint_repo.get_with_secrets_by_slug, slug
                    )
                except NotFoundError:
                    continue
                endpoints_by_id[event.endpoint_id] = bundle

            ep = bundle.endpoint
            # Transition expired open circuit to half_open and permit 1 probe event; release others.
            if ep.circuit_state == "open" and (
                ep.circuit_open_until_ms is None or ep.circuit_open_until_ms <= now_ms
            ):
                await asyncio.to_thread(
                    self._endpoint_repo.update_circuit_state,
                    ep.id,
                    "half_open",
                    ep.consecutive_failures,
                    None,
                    now_ms=now_ms,
                )
                bundle = await asyncio.to_thread(self._endpoint_repo.get_with_secrets_by_slug, slug)
                endpoints_by_id[event.endpoint_id] = bundle
                ep = bundle.endpoint

            if ep.circuit_state == "half_open":
                if ep.id in half_open_probed:
                    # Defer sibling events slightly while the single half-open probe runs.
                    await asyncio.to_thread(
                        self._release_deferred_claim,
                        event.id,
                        defer_until_ms=now_ms + 2_000,
                        now_ms=now_ms,
                    )
                    continue
                half_open_probed.add(ep.id)

            sem = self._get_semaphore(ep.id, ep.concurrency_limit)
            tasks.append(asyncio.create_task(self._deliver_claimed_event(event, bundle, sem)))

        if tasks:
            await asyncio.gather(*tasks)
        return len(claimed)

    def _release_deferred_claim(self, event_id: str, *, defer_until_ms: int, now_ms: int) -> None:
        self._event_repo._engine.run_write_tx(
            lambda conn: conn.execute(
                """
                UPDATE events
                SET status = 'retry_scheduled',
                    locked_until_ms = NULL,
                    lock_owner = NULL,
                    next_attempt_at_ms = ?,
                    updated_at_ms = ?
                WHERE id = ? AND status = 'delivering';
                """,
                (defer_until_ms, now_ms, event_id),
            )
        )

    async def _deliver_claimed_event(
        self,
        event: EventRecord,
        bundle: EndpointWithSecrets,
        sem: asyncio.Semaphore,
    ) -> None:
        async with sem:
            await self.execute_delivery(
                event=event,
                bundle=bundle,
                destination_url=bundle.endpoint.target_url,
                is_production_target=True,
                attempt_kind="scheduled",
            )

    async def execute_sync_delivery(
        self,
        *,
        event: EventRecord,
        bundle: EndpointWithSecrets,
        timeout_ms_override: int | None = None,
    ) -> tuple[DeliveryAttemptRecord, DeliveryHttpResult]:
        """Execute a synchronous passthrough delivery enforcing circuit state & concurrency cap."""
        ep = bundle.endpoint
        now_ms = self._clock_ms()
        effective_timeout_ms = (
            timeout_ms_override if timeout_ms_override is not None else ep.timeout_ms
        )

        if ep.circuit_state == "open":
            if ep.circuit_open_until_ms is not None and ep.circuit_open_until_ms > now_ms:
                fast_fail = DeliveryHttpResult(
                    outcome="network_error",
                    duration_ms=0,
                    error_detail="Endpoint circuit breaker is open; failing fast",
                )
                att_in = DeliveryAttemptInput(
                    event_id=event.id,
                    attempt_number=event.attempt_count + 1,
                    attempt_kind="sync_passthrough",
                    destination_url=ep.target_url,
                    is_production_target=True,
                    request_started_at_ms=now_ms,
                    duration_ms=0,
                    outcome="network_error",
                    error_detail=fast_fail.error_detail,
                )
                rec = await asyncio.to_thread(
                    lambda: self._event_repo.record_attempt_and_transition(
                        att_in,
                        new_event_status="failed_sync",
                        now_ms=now_ms,
                    )
                )
                return rec, fast_fail

            await asyncio.to_thread(
                self._endpoint_repo.update_circuit_state,
                ep.id,
                "half_open",
                ep.consecutive_failures,
                None,
                now_ms=now_ms,
            )

        sem = self._get_semaphore(ep.id, ep.concurrency_limit)
        try:
            await asyncio.wait_for(
                sem.acquire(),
                timeout=max(0.1, effective_timeout_ms / 1000.0),
            )
        except TimeoutError:
            busy_res = DeliveryHttpResult(
                outcome="timeout",
                duration_ms=effective_timeout_ms,
                error_detail="Endpoint concurrency limit saturated within sync deadline",
            )
            att_in = DeliveryAttemptInput(
                event_id=event.id,
                attempt_number=event.attempt_count + 1,
                attempt_kind="sync_passthrough",
                destination_url=ep.target_url,
                is_production_target=True,
                request_started_at_ms=now_ms,
                duration_ms=effective_timeout_ms,
                outcome="timeout",
                error_detail=busy_res.error_detail,
            )
            rec = await asyncio.to_thread(
                lambda: self._event_repo.record_attempt_and_transition(
                    att_in,
                    new_event_status="failed_sync",
                    now_ms=now_ms,
                )
            )
            return rec, busy_res

        try:
            return await self.execute_delivery(
                event=event,
                bundle=bundle,
                destination_url=ep.target_url,
                is_production_target=True,
                attempt_kind="sync_passthrough",
                timeout_ms_override=effective_timeout_ms,
            )
        finally:
            sem.release()

    async def execute_delivery(
        self,
        *,
        event: EventRecord,
        bundle: EndpointWithSecrets,
        destination_url: str,
        is_production_target: bool,
        attempt_kind: AttemptKind,
        timeout_ms_override: int | None = None,
    ) -> tuple[DeliveryAttemptRecord, DeliveryHttpResult]:
        """Deliver an event (scheduled, sync_passthrough, or manual_replay) & persist outcome."""
        ep = bundle.endpoint
        effective_timeout_ms = (
            timeout_ms_override if timeout_ms_override is not None else ep.timeout_ms
        )
        started_ms = self._clock_ms()
        prod_attempt_num = event.attempt_count + 1
        telegram_secret_token: str | None = None
        if is_production_target and event.provider == "telegram" and event.signature_valid == 1:
            telegram_secret_token = bundle.secrets.signing_secret or bundle.secrets.verify_token

        outbound_headers = build_outbound_headers(
            event.headers,
            event_id=event.id,
            provider=event.provider,
            attempt_number=prod_attempt_num,
            raw_body=event.raw_body,
            is_replay=(attempt_kind == "manual_replay"),
            downstream_signing_secret=bundle.secrets.downstream_signing_secret,
            telegram_secret_token=telegram_secret_token,
            now_epoch=started_ms // 1000,
        )

        target_with_query = (
            f"{destination_url}{'&' if '?' in destination_url else '?'}{event.query_string}"
            if event.query_string
            else destination_url
        )

        http_result = await self._delivery_client.deliver(
            method=event.http_method,
            target_url=target_with_query,
            headers=outbound_headers,
            raw_body=event.raw_body,
            timeout_ms=effective_timeout_ms,
            allow_loopback_local_replay=(not is_production_target),
        )

        finished_ms = self._clock_ms()
        new_status: EventStatus | None = None
        next_attempt_ms: int | None = None
        dlq_reason: str | None = None

        if is_production_target:
            if http_result.is_2xx:
                new_status = "delivered"
            elif attempt_kind == "sync_passthrough":
                new_status = "failed_sync"
            elif attempt_kind == "manual_replay":
                # Failed manual production replay keeps event in dead_letter for inspection.
                new_status = "dead_letter"
                dlq_reason = (
                    "ssrf_blocked"
                    if http_result.outcome == "ssrf_blocked"
                    else "manual_replay_failed"
                )
            else:
                should_retry, reason = classify_delivery_retry(
                    http_result, retry_on_4xx=ep.retry_on_4xx
                )
                if should_retry and prod_attempt_num < ep.max_attempts:
                    delay_ms = compute_retry_delay_ms(
                        prod_attempt_num,
                        now_ms=finished_ms,
                        retry_after_header=http_result.retry_after_header,
                    )
                    new_status = "retry_scheduled"
                    next_attempt_ms = finished_ms + delay_ms
                else:
                    new_status = "dead_letter"
                    dlq_reason = (
                        "max_attempts_exhausted"
                        if should_retry and prod_attempt_num >= ep.max_attempts
                        else reason
                    )

        attempt_input = DeliveryAttemptInput(
            event_id=event.id,
            attempt_number=prod_attempt_num,
            attempt_kind=attempt_kind,
            destination_url=destination_url,
            is_production_target=is_production_target,
            request_started_at_ms=started_ms,
            duration_ms=http_result.duration_ms,
            response_status=http_result.response_status,
            response_headers=http_result.response_headers,
            response_body_excerpt=http_result.response_body_excerpt,
            outcome=http_result.outcome,
            error_detail=http_result.error_detail,
        )

        recorded = await asyncio.to_thread(
            lambda: self._event_repo.record_attempt_and_transition(
                attempt_input,
                new_event_status=new_status,
                next_attempt_at_ms=next_attempt_ms,
                dead_letter_reason=dlq_reason,
                now_ms=finished_ms,
            )
        )

        if is_production_target:
            latest_ep = await asyncio.to_thread(self._endpoint_repo.get_by_id, ep.id)
            next_c_state, next_failures, open_until = evaluate_circuit_transition(
                current_state=latest_ep.circuit_state,
                consecutive_failures=latest_ep.consecutive_failures,
                outcome=http_result.outcome,
                response_status=http_result.response_status,
                now_ms=finished_ms,
                failure_threshold=self._failure_threshold,
                cooldown_ms=self._circuit_cooldown_ms,
            )
            if (
                next_c_state != latest_ep.circuit_state
                or next_failures != latest_ep.consecutive_failures
            ):
                await asyncio.to_thread(
                    lambda: self._endpoint_repo.update_circuit_state(
                        ep.id,
                        next_c_state,
                        next_failures,
                        open_until,
                        now_ms=finished_ms,
                    )
                )

        return recorded, http_result
