"""Reproducible HookSplit SQLite WAL ingestion, durability, and outage-recovery benchmark."""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import ctypes.wintypes
import hashlib
import hmac
import json
import math
import os
import platform
import sqlite3
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

import httpx

from hooksplit.app import create_app
from hooksplit.config import AppConfig
from hooksplit.crypto import generate_api_token, generate_secret_key
from hooksplit.network import PrivateTargetPolicy, SafeDeliveryClient


def _current_rss_mib() -> float:
    """Measure current process Working Set / RSS in MiB across Windows and POSIX."""
    if sys.platform == "win32":

        class _ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.wintypes.DWORD),
                ("PageFaultCount", ctypes.wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        pmc = _ProcessMemoryCounters()
        pmc.cb = ctypes.sizeof(_ProcessMemoryCounters)
        get_proc = ctypes.windll.kernel32.GetCurrentProcess
        get_proc.restype = ctypes.wintypes.HANDLE
        proc_handle = get_proc()
        get_mem = ctypes.windll.psapi.GetProcessMemoryInfo
        get_mem.argtypes = [
            ctypes.wintypes.HANDLE,
            ctypes.POINTER(_ProcessMemoryCounters),
            ctypes.wintypes.DWORD,
        ]
        get_mem.restype = ctypes.wintypes.BOOL
        ok = get_mem(proc_handle, ctypes.byref(pmc), pmc.cb)
        if ok:
            return round(pmc.WorkingSetSize / (1024 * 1024), 2)
        return 0.0

    import resource

    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    divisor = (1024 * 1024) if sys.platform == "darwin" else 1024
    return round(usage / divisor, 2)


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return round(sorted_vals[idx], 2)


@dataclass(frozen=True, slots=True)
class ModeBenchmarkResult:
    """Measured latency, throughput, memory, and zero-loss recovery metrics for one sync mode."""

    sqlite_synchronous: str
    total_events: int
    concurrency: int
    payload_bytes: int
    elapsed_seconds: float
    requests_per_second: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    rss_mib: float
    persisted_during_outage: int
    delivered_after_recovery: int
    dropped_events: int


async def _run_mode_benchmark(
    sync_mode: Literal["FULL", "NORMAL"],
    *,
    total_events: int,
    concurrency: int,
) -> ModeBenchmarkResult:
    with tempfile.TemporaryDirectory(prefix=f"hs_bench_{sync_mode.lower()}_") as tmp_str:
        tmp_dir = Path(tmp_str)
        admin_tok = generate_api_token().raw_token
        signing_secret = "bench_github_hmac_secret_2026"
        cfg = AppConfig(
            host="127.0.0.1",
            port=8787,
            db_path=tmp_dir / "bench.db",
            secret_key=generate_secret_key(),
            admin_token=admin_tok,
            sqlite_synchronous=sync_mode,
        )

        # Simulate downstream outage during burst ingestion, then healthy 200 OK during drain!
        downstream_online = [False]
        delivered_count = [0]

        def _downstream_handler(_req: httpx.Request) -> httpx.Response:
            if not downstream_online[0]:
                return httpx.Response(503, json={"outage": True})
            delivered_count[0] += 1
            return httpx.Response(200, json={"ok": True})

        delivery_client = SafeDeliveryClient(
            policy=PrivateTargetPolicy(),
            transport_override=httpx.MockTransport(_downstream_handler),
        )
        app = create_app(
            cfg,
            delivery_client=delivery_client,
            start_background_workers=False,
        )

        # Build ~2 KiB realistic JSON payload & valid HMAC-SHA256 signature
        padding = "x" * 1850
        sample_doc = {
            "action": "completed",
            "repository": {"full_name": "hossainbuilds/hooksplit"},
            "workflow_job": {"id": 99112233, "log_excerpt": padding},
        }
        raw_body = json.dumps(sample_doc, separators=(",", ":")).encode("utf-8")
        sig = "sha256=" + hmac.new(signing_secret.encode(), raw_body, hashlib.sha256).hexdigest()

        try:
            async with app.router.lifespan_context(app):
                transport = httpx.ASGITransport(app=app)
                async with httpx.AsyncClient(transport=transport, base_url="http://bench") as api:
                    ep_resp = await api.post(
                        "/api/v1/endpoints",
                        headers={"Authorization": f"Bearer {admin_tok}"},
                        json={
                            "slug": "bench-gh",
                            "name": "Benchmark GitHub",
                            "provider": "github",
                            "target_url": "https://prod.example.com/webhooks/github",
                            "rate_limit_rps": 5000,
                            "concurrency_limit": 25,
                            "secrets": {"signing_secret": signing_secret},
                        },
                    )
                    assert ep_resp.status_code == 201

                    # Warmup 5 requests
                    for w in range(5):
                        r = await api.post(
                            "/in/bench-gh",
                            content=raw_body,
                            headers={
                                "Content-Type": "application/json",
                                "X-Hub-Signature-256": sig,
                                "X-GitHub-Event": "workflow_job",
                                "X-GitHub-Delivery": f"warmup-{w}",
                            },
                        )
                        assert r.status_code == 200

                    downstream_online[0] = True
                    worker = app.state.container.delivery_worker
                    while await worker.run_once() > 0:
                        pass
                    delivered_count[0] = 0
                    downstream_online[0] = False

                    sem = asyncio.Semaphore(max(1, concurrency))
                    latencies_ms: list[float] = []

                    async def _send_one(idx: int) -> None:
                        async with sem:
                            t0 = time.perf_counter()
                            resp = await api.post(
                                "/in/bench-gh",
                                content=raw_body,
                                headers={
                                    "Content-Type": "application/json",
                                    "X-Hub-Signature-256": sig,
                                    "X-GitHub-Event": "workflow_job",
                                    "X-GitHub-Delivery": f"bench-{sync_mode}-{idx}",
                                },
                            )
                            dt_ms = (time.perf_counter() - t0) * 1000.0
                            assert resp.status_code == 200
                            latencies_ms.append(dt_ms)

                    wall_t0 = time.perf_counter()
                    await asyncio.gather(*(_send_one(i) for i in range(total_events)))
                    elapsed = max(0.001, time.perf_counter() - wall_t0)

                    # Verify 100% persisted during outage, then bring downstream back online & drain
                    ep_info = (
                        await api.get(
                            "/api/v1/endpoints/bench-gh",
                            headers={"Authorization": f"Bearer {admin_tok}"},
                        )
                    ).json()
                    persisted_queued = int(ep_info["queued_count"])

                    downstream_online[0] = True
                    while await worker.run_once() > 0:
                        pass

                    rss_now = _current_rss_mib()
                    sorted_lat = sorted(latencies_ms)
                    return ModeBenchmarkResult(
                        sqlite_synchronous=sync_mode,
                        total_events=total_events,
                        concurrency=concurrency,
                        payload_bytes=len(raw_body),
                        elapsed_seconds=round(elapsed, 3),
                        requests_per_second=round(total_events / elapsed, 1),
                        p50_ms=_percentile(sorted_lat, 50.0),
                        p95_ms=_percentile(sorted_lat, 95.0),
                        p99_ms=_percentile(sorted_lat, 99.0),
                        rss_mib=rss_now,
                        persisted_during_outage=persisted_queued,
                        delivered_after_recovery=delivered_count[0],
                        dropped_events=total_events - delivered_count[0],
                    )
        finally:
            await delivery_client.aclose()


async def _main_async(full_events: int, normal_events: int, concurrency: int) -> int:
    cpu_name = (
        os.environ.get("PROCESSOR_IDENTIFIER")
        or platform.processor()
        or platform.machine()
        or "unknown"
    )
    hw_info = {
        "os": platform.platform(),
        "cpu": cpu_name.strip(),
        "logical_cores": os.cpu_count() or 1,
        "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
    }

    full_res = await _run_mode_benchmark(
        "FULL",
        total_events=full_events,
        concurrency=concurrency,
    )
    normal_res = await _run_mode_benchmark(
        "NORMAL",
        total_events=normal_events,
        concurrency=concurrency,
    )

    report = {
        "environment": hw_info,
        "results": [asdict(full_res), asdict(normal_res)],
    }
    sys.stdout.write(json.dumps(report, indent=2) + "\n")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run HookSplit SQLite WAL benchmark.")
    parser.add_argument("--full-events", type=int, default=150)
    parser.add_argument("--normal-events", type=int, default=300)
    parser.add_argument("--concurrency", type=int, default=16)
    args = parser.parse_args()
    return asyncio.run(
        _main_async(
            full_events=args.full_events,
            normal_events=args.normal_events,
            concurrency=args.concurrency,
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
