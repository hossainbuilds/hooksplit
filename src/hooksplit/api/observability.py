"""Operational diagnostics: /healthz, /readyz, and Prometheus /metrics (INV-09, INV-10)."""

from __future__ import annotations

import asyncio
import sqlite3
import time
from pathlib import Path
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from hooksplit import __version__
from hooksplit.api.auth import authenticate_bearer
from hooksplit.api.errors import json_error, json_response
from hooksplit.config import AppConfig
from hooksplit.exceptions import StorageError
from hooksplit.storage import ApiTokenRepository, SQLiteEngine
from hooksplit.tap import TapHub

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def _escape_prom_label(val: str) -> str:
    return val.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _compute_sqlite_disk_bytes(db_path: Path) -> int:
    total = 0
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{db_path}{suffix}")
        try:
            if candidate.is_file():
                total += candidate.stat().st_size
        except OSError:
            continue
    return total


def _collect_db_metrics_snapshot(conn: sqlite3.Connection) -> dict[str, Any]:
    ep_rows = conn.execute(
        """
        SELECT provider, delivery_mode, circuit_state, is_enabled, COUNT(*) AS cnt
        FROM endpoints
        GROUP BY provider, delivery_mode, circuit_state, is_enabled;
        """
    ).fetchall()

    ev_rows = conn.execute(
        """
        SELECT ep.slug AS endpoint_slug, e.provider AS provider, e.status AS status, COUNT(*) AS cnt
        FROM events e
        JOIN endpoints ep ON ep.id = e.endpoint_id
        GROUP BY ep.slug, e.provider, e.status;
        """
    ).fetchall()

    att_rows = conn.execute(
        """
        SELECT attempt_kind, outcome, COUNT(*) AS cnt
        FROM delivery_attempts
        GROUP BY attempt_kind, outcome;
        """
    ).fetchall()

    return {
        "endpoints": [
            (
                str(r["provider"]),
                str(r["delivery_mode"]),
                str(r["circuit_state"]),
                "true" if bool(r["is_enabled"]) else "false",
                int(r["cnt"]),
            )
            for r in ep_rows
        ],
        "events": [
            (
                str(r["endpoint_slug"]),
                str(r["provider"]),
                str(r["status"]),
                int(r["cnt"]),
            )
            for r in ev_rows
        ],
        "attempts": [(str(r["attempt_kind"]), str(r["outcome"]), int(r["cnt"])) for r in att_rows],
    }


async def handle_healthz(_request: Request) -> JSONResponse:
    """Lightweight liveness probe (GET /healthz)."""
    return json_response(
        {
            "status": "ok",
            "version": __version__,
        },
        status_code=200,
    )


async def handle_readyz(
    _request: Request,
    *,
    sqlite_engine: SQLiteEngine,
) -> JSONResponse:
    """Deep readiness probe verifying SQLite WAL read pool + single-writer health (GET /readyz)."""
    parent_dir = sqlite_engine.db_path.resolve().parent
    if not parent_dir.is_dir():
        return json_error(
            503,
            "not_ready",
            "SQLite parent directory does not exist",
        )

    try:
        read_row = await asyncio.wait_for(
            sqlite_engine.read(lambda conn: conn.execute("SELECT 1 AS ok;").fetchone()),
            timeout=2.0,
        )
        write_row = await asyncio.wait_for(
            sqlite_engine.write(lambda conn: conn.execute("SELECT 1 AS ok;").fetchone()),
            timeout=2.0,
        )
        if read_row is None or write_row is None:
            return json_error(503, "not_ready", "SQLite readiness probe returned empty result")
    except (StorageError, TimeoutError, OSError) as exc:
        return json_error(
            503,
            "not_ready",
            f"SQLite storage engine unavailable: {exc}",
        )

    return json_response(
        {
            "status": "ready",
            "sqlite": "ok",
            "version": __version__,
        },
        status_code=200,
    )


async def handle_metrics(
    request: Request,
    *,
    config: AppConfig,
    sqlite_engine: SQLiteEngine,
    token_repo: ApiTokenRepository,
    tap_hub: TapHub,
    started_at_monotonic: float,
) -> Response:
    """Authenticated Prometheus 0.0.4 metrics endpoint (GET /metrics)."""
    principal, err = await authenticate_bearer(
        request,
        config=config,
        token_repo=token_repo,
        allowed_roles={"admin", "metrics"},
    )
    if err is not None or principal is None:
        return err or json_error(401, "authentication_required", "Unauthorized")

    snapshot = await sqlite_engine.read(_collect_db_metrics_snapshot)
    disk_bytes = await asyncio.to_thread(_compute_sqlite_disk_bytes, sqlite_engine.db_path)
    uptime_sec = max(0.0, time.monotonic() - started_at_monotonic)

    subs = tap_hub.subscribers_snapshot
    active_taps = len(subs)
    dropped_tap_frames = tap_hub.total_dropped_frames

    lines: list[str] = [
        "# HELP hooksplit_build_info Build and release version metadata.",
        "# TYPE hooksplit_build_info gauge",
        f'hooksplit_build_info{{version="{_escape_prom_label(__version__)}"}} 1',
        "# HELP hooksplit_uptime_seconds Gateway process uptime in seconds.",
        "# TYPE hooksplit_uptime_seconds gauge",
        f"hooksplit_uptime_seconds {uptime_sec:.3f}",
        "# HELP hooksplit_sqlite_size_bytes Total on-disk bytes of SQLite DB, WAL, and SHM files.",
        "# TYPE hooksplit_sqlite_size_bytes gauge",
        f"hooksplit_sqlite_size_bytes {disk_bytes}",
        "# HELP hooksplit_tap_active_subscribers Active outbound WebSocket tap connections.",
        "# TYPE hooksplit_tap_active_subscribers gauge",
        f"hooksplit_tap_active_subscribers {active_taps}",
        "# HELP hooksplit_tap_dropped_frames_total Lifetime slow-consumer dropped tap frames.",
        "# TYPE hooksplit_tap_dropped_frames_total counter",
        f"hooksplit_tap_dropped_frames_total {dropped_tap_frames}",
        "# HELP hooksplit_endpoints_configured Configured endpoints by provider and circuit.",
        "# TYPE hooksplit_endpoints_configured gauge",
    ]

    for prov, mode, c_state, enabled_str, cnt in snapshot["endpoints"]:
        lines.append(
            "hooksplit_endpoints_configured{"
            f'provider="{_escape_prom_label(prov)}",'
            f'delivery_mode="{_escape_prom_label(mode)}",'
            f'circuit_state="{_escape_prom_label(c_state)}",'
            f'enabled="{enabled_str}"'
            f"}} {cnt}"
        )

    lines.extend(
        [
            "# HELP hooksplit_events_stored Stored webhook events by endpoint and status.",
            "# TYPE hooksplit_events_stored gauge",
        ]
    )
    for slug, prov, st, cnt in snapshot["events"]:
        lines.append(
            "hooksplit_events_stored{"
            f'endpoint_slug="{_escape_prom_label(slug)}",'
            f'provider="{_escape_prom_label(prov)}",'
            f'status="{_escape_prom_label(st)}"'
            f"}} {cnt}"
        )

    lines.extend(
        [
            "# HELP hooksplit_delivery_attempts_stored Delivery attempts by kind and outcome.",
            "# TYPE hooksplit_delivery_attempts_stored counter",
        ]
    )
    for kind, outcome, cnt in snapshot["attempts"]:
        lines.append(
            "hooksplit_delivery_attempts_stored{"
            f'attempt_kind="{_escape_prom_label(kind)}",'
            f'outcome="{_escape_prom_label(outcome)}"'
            f"}} {cnt}"
        )

    body_text = "\n".join(lines) + "\n"
    return Response(
        content=body_text.encode("utf-8"),
        status_code=200,
        media_type=PROMETHEUS_CONTENT_TYPE,
        headers={
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )
