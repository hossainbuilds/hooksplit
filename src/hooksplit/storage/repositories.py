"""Parameterized SQLite repositories for endpoints, events, attempts, tokens, and audits."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from collections.abc import Mapping, Sequence
from typing import Any, cast
from urllib.parse import urlsplit

from hooksplit.crypto.primitives import (
    SecretBox,
    constant_time_equal,
    generate_api_token,
    generate_id,
    hash_api_token,
)
from hooksplit.exceptions import ConflictError, NotFoundError, StorageError
from hooksplit.storage.engine import SQLiteEngine
from hooksplit.storage.fts import (
    redact_headers,
    redact_payload_for_text_view,
    sanitize_fts5_query,
)
from hooksplit.storage.models import (
    VALID_DELIVERY_MODES,
    VALID_PROVIDERS,
    VALID_TOKEN_ROLES,
    ApiTokenRecord,
    AttemptKind,
    AttemptOutcome,
    AuditLogRecord,
    CircuitState,
    DeliveryAttemptInput,
    DeliveryAttemptRecord,
    DeliveryMode,
    EndpointCreateInput,
    EndpointRecord,
    EndpointSecrets,
    EndpointUpdateInput,
    EndpointWithSecrets,
    EventCreateInput,
    EventRecord,
    EventStatus,
    ProviderName,
    PruneStats,
    TokenRole,
)

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$")
_MAX_EXCERPT_BYTES = 65_536


def _now_ms() -> int:
    return int(time.time() * 1000)


def _validate_slug(slug: str) -> str:
    normalized = slug.strip().lower()
    if not _SLUG_RE.match(normalized):
        raise StorageError(
            f"Invalid endpoint slug {slug!r}: must be 3..64 lowercase alphanumeric or hyphen chars"
        )
    return normalized


def _validate_target_url(url: str) -> str:
    cleaned = url.strip()
    parsed = urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise StorageError(
            f"Invalid target_url {url!r}: must be a complete http:// or https:// URL"
        )
    return cleaned


def _resolve_and_validate_delivery_policy(
    *,
    provider: str,
    delivery_mode: str,
    timeout_ms: int | None,
    max_attempts: int,
    concurrency_limit: int,
    rate_limit_rps: int,
) -> int:
    if provider not in VALID_PROVIDERS:
        raise StorageError(f"Unsupported provider: {provider!r}")
    if delivery_mode not in VALID_DELIVERY_MODES:
        raise StorageError(f"Unsupported delivery_mode: {delivery_mode!r}")
    if delivery_mode == "discord_auto_defer" and provider != "discord":
        raise StorageError(
            "delivery_mode 'discord_auto_defer' is only valid for 'discord' endpoints"
        )

    is_discord_sync = provider == "discord" and delivery_mode == "sync_passthrough"
    resolved_timeout = (2500 if is_discord_sync else 10_000) if timeout_ms is None else timeout_ms
    if not (500 <= resolved_timeout <= 30_000):
        raise StorageError(f"timeout_ms must be between 500 and 30000, got {resolved_timeout}")
    if is_discord_sync and resolved_timeout > 2500:
        raise StorageError(
            "Discord sync_passthrough endpoints require timeout_ms <= 2500 "
            "to satisfy Discord's 3-second interaction deadline (INV-07)"
        )
    if not (1 <= max_attempts <= 20):
        raise StorageError(f"max_attempts must be between 1 and 20, got {max_attempts}")
    if not (1 <= concurrency_limit <= 50):
        raise StorageError(f"concurrency_limit must be between 1 and 50, got {concurrency_limit}")
    if not (1 <= rate_limit_rps <= 5000):
        raise StorageError(f"rate_limit_rps must be between 1 and 5000, got {rate_limit_rps}")
    return resolved_timeout


def _parse_headers_json(raw_json: str) -> tuple[tuple[str, str], ...]:
    loaded = json.loads(raw_json)
    if not isinstance(loaded, list):
        return ()
    pairs: list[tuple[str, str]] = []
    for item in loaded:
        if isinstance(item, list) and len(item) == 2:
            pairs.append((str(item[0]), str(item[1])))
    return tuple(pairs)


def _parse_str_tuple_json(raw_json: str) -> tuple[str, ...]:
    loaded = json.loads(raw_json)
    if not isinstance(loaded, list):
        return ()
    return tuple(str(x) for x in loaded)


class EndpointRepository:
    """Encrypted-at-rest CRUD repository for webhook endpoints."""

    def __init__(self, engine: SQLiteEngine, secret_box: SecretBox) -> None:
        self._engine = engine
        self._secret_box = secret_box

    def _row_to_record(
        self, row: sqlite3.Row, *, pre_decrypted: EndpointSecrets | None = None
    ) -> EndpointRecord:
        secrets = (
            pre_decrypted
            if pre_decrypted is not None
            else EndpointSecrets.from_dict(
                self._secret_box.decrypt_json(bytes(row["encrypted_secrets"]))
            )
        )
        return EndpointRecord(
            id=str(row["id"]),
            slug=str(row["slug"]),
            name=str(row["name"]),
            provider=cast(ProviderName, str(row["provider"])),
            delivery_mode=cast(DeliveryMode, str(row["delivery_mode"])),
            target_url=str(row["target_url"]),
            secrets_configured=secrets.configured_keys(),
            reject_invalid_sig=bool(row["reject_invalid_sig"]),
            max_attempts=int(row["max_attempts"]),
            timeout_ms=int(row["timeout_ms"]),
            concurrency_limit=int(row["concurrency_limit"]),
            retry_on_4xx=bool(row["retry_on_4xx"]),
            rate_limit_rps=int(row["rate_limit_rps"]),
            redact_headers=_parse_str_tuple_json(str(row["redact_headers_json"])),
            redact_json_paths=_parse_str_tuple_json(str(row["redact_json_paths"])),
            circuit_state=cast(CircuitState, str(row["circuit_state"])),
            consecutive_failures=int(row["consecutive_failures"]),
            circuit_open_until_ms=(
                int(row["circuit_open_until_ms"])
                if row["circuit_open_until_ms"] is not None
                else None
            ),
            is_enabled=bool(row["is_enabled"]),
            created_at_ms=int(row["created_at_ms"]),
            updated_at_ms=int(row["updated_at_ms"]),
        )

    def create(
        self,
        data: EndpointCreateInput,
        *,
        now_ms: int | None = None,
    ) -> EndpointRecord:
        slug = _validate_slug(data.slug)
        target_url = _validate_target_url(data.target_url)
        name = data.name.strip()
        if not (1 <= len(name) <= 120):
            raise StorageError("Endpoint name must be between 1 and 120 characters")
        resolved_timeout = _resolve_and_validate_delivery_policy(
            provider=data.provider,
            delivery_mode=data.delivery_mode,
            timeout_ms=data.timeout_ms,
            max_attempts=data.max_attempts,
            concurrency_limit=data.concurrency_limit,
            rate_limit_rps=data.rate_limit_rps,
        )

        ts = _now_ms() if now_ms is None else now_ms
        endpoint_id = generate_id("ep", now_ms=ts)
        encrypted_blob = self._secret_box.encrypt_json(data.secrets.to_dict())
        redact_headers_json = json.dumps(
            [h.strip().lower() for h in data.redact_headers if h.strip()]
        )
        redact_paths_json = json.dumps([p.strip() for p in data.redact_json_paths if p.strip()])

        def _tx(conn: sqlite3.Connection) -> sqlite3.Row:
            existing = conn.execute("SELECT id FROM endpoints WHERE slug = ?;", (slug,)).fetchone()
            if existing is not None:
                raise ConflictError(f"Endpoint with slug {slug!r} already exists")
            conn.execute(
                """
                INSERT INTO endpoints (
                    id, slug, name, provider, delivery_mode, target_url,
                    encrypted_secrets, reject_invalid_sig, max_attempts, timeout_ms,
                    concurrency_limit, retry_on_4xx, rate_limit_rps,
                    redact_headers_json, redact_json_paths,
                    circuit_state, consecutive_failures, circuit_open_until_ms,
                    is_enabled, created_at_ms, updated_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'closed', 0, NULL, ?, ?, ?);
                """,
                (
                    endpoint_id,
                    slug,
                    name,
                    data.provider,
                    data.delivery_mode,
                    target_url,
                    encrypted_blob,
                    1 if data.reject_invalid_sig else 0,
                    data.max_attempts,
                    resolved_timeout,
                    data.concurrency_limit,
                    1 if data.retry_on_4xx else 0,
                    data.rate_limit_rps,
                    redact_headers_json,
                    redact_paths_json,
                    1 if data.is_enabled else 0,
                    ts,
                    ts,
                ),
            )
            row: sqlite3.Row | None = conn.execute(
                "SELECT * FROM endpoints WHERE id = ?;", (endpoint_id,)
            ).fetchone()
            assert row is not None
            return row

        row = self._engine.run_write_tx(_tx)
        return self._row_to_record(row, pre_decrypted=data.secrets)

    def get_by_slug(self, slug: str) -> EndpointRecord:
        normalized = slug.strip().lower()
        row = self._engine.run_read(
            lambda conn: conn.execute(
                "SELECT * FROM endpoints WHERE slug = ?;", (normalized,)
            ).fetchone()
        )
        if row is None:
            raise NotFoundError(f"Endpoint {slug!r} not found")
        return self._row_to_record(row)

    def get_by_id(self, endpoint_id: str) -> EndpointRecord:
        row = self._engine.run_read(
            lambda conn: conn.execute(
                "SELECT * FROM endpoints WHERE id = ?;", (endpoint_id,)
            ).fetchone()
        )
        if row is None:
            raise NotFoundError(f"Endpoint id {endpoint_id!r} not found")
        return self._row_to_record(row)

    def get_with_secrets_by_slug(self, slug: str) -> EndpointWithSecrets:
        normalized = slug.strip().lower()
        row = self._engine.run_read(
            lambda conn: conn.execute(
                "SELECT * FROM endpoints WHERE slug = ?;", (normalized,)
            ).fetchone()
        )
        if row is None:
            raise NotFoundError(f"Endpoint {slug!r} not found")
        decrypted = EndpointSecrets.from_dict(
            self._secret_box.decrypt_json(bytes(row["encrypted_secrets"]))
        )
        return EndpointWithSecrets(
            endpoint=self._row_to_record(row, pre_decrypted=decrypted),
            secrets=decrypted,
        )

    def list_all(self) -> list[EndpointRecord]:
        rows = self._engine.run_read(
            lambda conn: conn.execute(
                "SELECT * FROM endpoints ORDER BY created_at_ms ASC;"
            ).fetchall()
        )
        return [self._row_to_record(r) for r in rows]

    def update_by_slug(
        self,
        slug: str,
        patch: EndpointUpdateInput,
        *,
        now_ms: int | None = None,
    ) -> EndpointRecord:
        normalized = slug.strip().lower()
        ts = _now_ms() if now_ms is None else now_ms

        def _tx(conn: sqlite3.Connection) -> sqlite3.Row:
            current = conn.execute(
                "SELECT * FROM endpoints WHERE slug = ?;", (normalized,)
            ).fetchone()
            if current is None:
                raise NotFoundError(f"Endpoint {slug!r} not found")

            name = patch.name.strip() if patch.name is not None else str(current["name"])
            if not (1 <= len(name) <= 120):
                raise StorageError("Endpoint name must be between 1 and 120 characters")
            target_url = (
                _validate_target_url(patch.target_url)
                if patch.target_url is not None
                else str(current["target_url"])
            )
            delivery_mode = (
                patch.delivery_mode
                if patch.delivery_mode is not None
                else str(current["delivery_mode"])
            )
            max_attempts = (
                patch.max_attempts
                if patch.max_attempts is not None
                else int(current["max_attempts"])
            )
            raw_timeout = (
                patch.timeout_ms if patch.timeout_ms is not None else int(current["timeout_ms"])
            )
            concurrency_limit = (
                patch.concurrency_limit
                if patch.concurrency_limit is not None
                else int(current["concurrency_limit"])
            )
            rate_limit_rps = (
                patch.rate_limit_rps
                if patch.rate_limit_rps is not None
                else int(current["rate_limit_rps"])
            )
            timeout_ms = _resolve_and_validate_delivery_policy(
                provider=str(current["provider"]),
                delivery_mode=delivery_mode,
                timeout_ms=raw_timeout,
                max_attempts=max_attempts,
                concurrency_limit=concurrency_limit,
                rate_limit_rps=rate_limit_rps,
            )

            encrypted_blob = (
                self._secret_box.encrypt_json(patch.secrets.to_dict())
                if patch.secrets is not None
                else bytes(current["encrypted_secrets"])
            )
            reject_invalid = (
                (1 if patch.reject_invalid_sig else 0)
                if patch.reject_invalid_sig is not None
                else int(current["reject_invalid_sig"])
            )
            retry_on_4xx = (
                (1 if patch.retry_on_4xx else 0)
                if patch.retry_on_4xx is not None
                else int(current["retry_on_4xx"])
            )
            redact_headers_json = (
                json.dumps([h.strip().lower() for h in patch.redact_headers if h.strip()])
                if patch.redact_headers is not None
                else str(current["redact_headers_json"])
            )
            redact_paths_json = (
                json.dumps([p.strip() for p in patch.redact_json_paths if p.strip()])
                if patch.redact_json_paths is not None
                else str(current["redact_json_paths"])
            )
            is_enabled = (
                (1 if patch.is_enabled else 0)
                if patch.is_enabled is not None
                else int(current["is_enabled"])
            )

            conn.execute(
                """
                UPDATE endpoints
                SET name = ?, target_url = ?, delivery_mode = ?, encrypted_secrets = ?,
                    reject_invalid_sig = ?, max_attempts = ?, timeout_ms = ?,
                    concurrency_limit = ?, retry_on_4xx = ?, rate_limit_rps = ?,
                    redact_headers_json = ?, redact_json_paths = ?,
                    is_enabled = ?, updated_at_ms = ?
                WHERE id = ?;
                """,
                (
                    name,
                    target_url,
                    delivery_mode,
                    encrypted_blob,
                    reject_invalid,
                    max_attempts,
                    timeout_ms,
                    concurrency_limit,
                    retry_on_4xx,
                    rate_limit_rps,
                    redact_headers_json,
                    redact_paths_json,
                    is_enabled,
                    ts,
                    str(current["id"]),
                ),
            )
            updated: sqlite3.Row | None = conn.execute(
                "SELECT * FROM endpoints WHERE id = ?;", (str(current["id"]),)
            ).fetchone()
            assert updated is not None
            return updated

        row = self._engine.run_write_tx(_tx)
        return self._row_to_record(row)

    def update_circuit_state(
        self,
        endpoint_id: str,
        state: CircuitState,
        consecutive_failures: int,
        open_until_ms: int | None,
        *,
        now_ms: int | None = None,
    ) -> None:
        ts = _now_ms() if now_ms is None else now_ms

        def _tx(conn: sqlite3.Connection) -> None:
            cursor = conn.execute(
                """
                UPDATE endpoints
                SET circuit_state = ?, consecutive_failures = ?,
                    circuit_open_until_ms = ?, updated_at_ms = ?
                WHERE id = ?;
                """,
                (state, consecutive_failures, open_until_ms, ts, endpoint_id),
            )
            if cursor.rowcount == 0:
                raise NotFoundError(f"Endpoint id {endpoint_id!r} not found")

        self._engine.run_write_tx(_tx)

    def delete_by_slug(self, slug: str, *, purge_events: bool = False) -> None:
        normalized = slug.strip().lower()

        def _tx(conn: sqlite3.Connection) -> None:
            row = conn.execute("SELECT id FROM endpoints WHERE slug = ?;", (normalized,)).fetchone()
            if row is None:
                raise NotFoundError(f"Endpoint {slug!r} not found")
            endpoint_id = str(row["id"])
            count_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM events WHERE endpoint_id = ?;", (endpoint_id,)
            ).fetchone()
            event_count = int(count_row["cnt"]) if count_row is not None else 0
            if event_count > 0 and not purge_events:
                raise ConflictError(
                    f"Endpoint {slug!r} has {event_count} stored events; "
                    "pass purge_events=True to delete"
                )
            if event_count > 0:
                conn.execute(
                    """
                    DELETE FROM events_fts
                    WHERE event_id IN (SELECT id FROM events WHERE endpoint_id = ?);
                    """,
                    (endpoint_id,),
                )
                conn.execute("DELETE FROM events WHERE endpoint_id = ?;", (endpoint_id,))
            conn.execute("DELETE FROM endpoints WHERE id = ?;", (endpoint_id,))

        self._engine.run_write_tx(_tx)


class EventRepository:
    """Durable raw-byte event, FTS5 search, delivery lease, attempt, and retention repository."""

    def __init__(self, engine: SQLiteEngine) -> None:
        self._engine = engine

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> EventRecord:
        return EventRecord(
            id=str(row["id"]),
            endpoint_id=str(row["endpoint_id"]),
            provider=cast(ProviderName, str(row["provider"])),
            provider_event_id=(
                str(row["provider_event_id"]) if row["provider_event_id"] is not None else None
            ),
            provider_event_type=(
                str(row["provider_event_type"]) if row["provider_event_type"] is not None else None
            ),
            http_method=str(row["http_method"]),
            query_string=str(row["query_string"]),
            headers=_parse_headers_json(str(row["headers_json"])),
            raw_body=bytes(row["raw_body"]),
            body_size_bytes=int(row["body_size_bytes"]),
            body_sha256=str(row["body_sha256"]),
            signature_valid=int(row["signature_valid"]),
            signature_error=(
                str(row["signature_error"]) if row["signature_error"] is not None else None
            ),
            status=cast(EventStatus, str(row["status"])),
            attempt_count=int(row["attempt_count"]),
            next_attempt_at_ms=(
                int(row["next_attempt_at_ms"]) if row["next_attempt_at_ms"] is not None else None
            ),
            locked_until_ms=(
                int(row["locked_until_ms"]) if row["locked_until_ms"] is not None else None
            ),
            lock_owner=str(row["lock_owner"]) if row["lock_owner"] is not None else None,
            dead_letter_reason=(
                str(row["dead_letter_reason"]) if row["dead_letter_reason"] is not None else None
            ),
            last_error=str(row["last_error"]) if row["last_error"] is not None else None,
            last_response_status=(
                int(row["last_response_status"])
                if row["last_response_status"] is not None
                else None
            ),
            received_at_ms=int(row["received_at_ms"]),
            delivered_at_ms=(
                int(row["delivered_at_ms"]) if row["delivered_at_ms"] is not None else None
            ),
            updated_at_ms=int(row["updated_at_ms"]),
        )

    @staticmethod
    def _row_to_attempt(row: sqlite3.Row) -> DeliveryAttemptRecord:
        resp_headers = (
            _parse_headers_json(str(row["response_headers_json"]))
            if row["response_headers_json"] is not None
            else None
        )
        return DeliveryAttemptRecord(
            id=str(row["id"]),
            event_id=str(row["event_id"]),
            attempt_number=int(row["attempt_number"]),
            attempt_kind=cast(AttemptKind, str(row["attempt_kind"])),
            destination_url=str(row["destination_url"]),
            is_production_target=bool(row["is_production_target"]),
            request_started_at_ms=int(row["request_started_at_ms"]),
            duration_ms=int(row["duration_ms"]),
            response_status=(
                int(row["response_status"]) if row["response_status"] is not None else None
            ),
            response_headers=resp_headers,
            response_body_excerpt=(
                bytes(row["response_body_excerpt"])
                if row["response_body_excerpt"] is not None
                else None
            ),
            outcome=cast(AttemptOutcome, str(row["outcome"])),
            error_detail=str(row["error_detail"]) if row["error_detail"] is not None else None,
        )

    def create(self, data: EventCreateInput, *, now_ms: int | None = None) -> EventRecord:
        ts = _now_ms() if now_ms is None else now_ms
        event_id = generate_id("evt", now_ms=ts)
        sanitized_headers = redact_headers(data.headers, data.redact_headers)
        headers_json = json.dumps([[k, v] for k, v in sanitized_headers], ensure_ascii=False)
        body_size = len(data.raw_body)
        body_sha256 = hashlib.sha256(data.raw_body).hexdigest()
        next_attempt = (
            (ts if data.next_attempt_at_ms is None else data.next_attempt_at_ms)
            if data.status in {"queued", "retry_scheduled"}
            else None
        )
        indexed_text = redact_payload_for_text_view(data.raw_body, data.redact_json_paths)

        def _tx(conn: sqlite3.Connection) -> sqlite3.Row:
            conn.execute(
                """
                INSERT INTO events (
                    id, endpoint_id, provider, provider_event_id, provider_event_type,
                    http_method, query_string, headers_json, raw_body,
                    body_size_bytes, body_sha256, signature_valid, signature_error,
                    status, attempt_count, next_attempt_at_ms,
                    locked_until_ms, lock_owner, dead_letter_reason,
                    last_error, last_response_status,
                    received_at_ms, delivered_at_ms, updated_at_ms
                ) VALUES (
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, 0, ?,
                    NULL, NULL, NULL,
                    NULL, NULL,
                    ?, NULL, ?
                );
                """,
                (
                    event_id,
                    data.endpoint_id,
                    data.provider,
                    data.provider_event_id,
                    data.provider_event_type,
                    data.http_method.upper(),
                    data.query_string,
                    headers_json,
                    data.raw_body,
                    body_size,
                    body_sha256,
                    data.signature_valid,
                    data.signature_error,
                    data.status,
                    next_attempt,
                    ts,
                    ts,
                ),
            )
            if indexed_text is not None or data.provider_event_id or data.provider_event_type:
                conn.execute(
                    """
                    INSERT INTO events_fts (
                        event_id, provider_event_id, provider_event_type, payload_text
                    ) VALUES (?, ?, ?, ?);
                    """,
                    (
                        event_id,
                        data.provider_event_id or "",
                        data.provider_event_type or "",
                        indexed_text or "",
                    ),
                )
            row: sqlite3.Row | None = conn.execute(
                "SELECT * FROM events WHERE id = ?;", (event_id,)
            ).fetchone()
            assert row is not None
            return row

        row = self._engine.run_write_tx(_tx)
        return self._row_to_event(row)

    def get_by_id(self, event_id: str) -> EventRecord:
        row = self._engine.run_read(
            lambda conn: conn.execute("SELECT * FROM events WHERE id = ?;", (event_id,)).fetchone()
        )
        if row is None:
            raise NotFoundError(f"Event {event_id!r} not found")
        return self._row_to_event(row)

    def list_attempts(self, event_id: str) -> list[DeliveryAttemptRecord]:
        rows = self._engine.run_read(
            lambda conn: conn.execute(
                """
                SELECT * FROM delivery_attempts
                WHERE event_id = ?
                ORDER BY attempt_number ASC;
                """,
                (event_id,),
            ).fetchall()
        )
        return [self._row_to_attempt(r) for r in rows]

    def search(
        self,
        *,
        endpoint_id: str | None = None,
        allowed_endpoint_ids: Sequence[str] | None = None,
        status: EventStatus | None = None,
        provider_event_id: str | None = None,
        provider_event_type: str | None = None,
        signature_valid: int | None = None,
        fts_query: str | None = None,
        since_ms: int | None = None,
        until_ms: int | None = None,
        before_received_ms: int | None = None,
        before_id: str | None = None,
        limit: int = 25,
    ) -> list[EventRecord]:
        clamped_limit = max(1, min(limit, 100))
        clauses: list[str] = []
        params: list[Any] = []

        if fts_query is not None and fts_query.strip():
            safe_fts = sanitize_fts5_query(fts_query)
            if not safe_fts:
                return []
            clauses.append("e.id IN (SELECT event_id FROM events_fts WHERE events_fts MATCH ?)")
            params.append(safe_fts)

        if endpoint_id is not None:
            clauses.append("e.endpoint_id = ?")
            params.append(endpoint_id)
        if allowed_endpoint_ids is not None:
            if not allowed_endpoint_ids:
                return []
            ph = ",".join("?" for _ in allowed_endpoint_ids)
            clauses.append(f"e.endpoint_id IN ({ph})")
            params.extend(allowed_endpoint_ids)
        if status is not None:
            clauses.append("e.status = ?")
            params.append(status)
        if provider_event_id is not None:
            clauses.append("e.provider_event_id = ?")
            params.append(provider_event_id)
        if provider_event_type is not None:
            clauses.append("e.provider_event_type = ?")
            params.append(provider_event_type)
        if signature_valid is not None:
            clauses.append("e.signature_valid = ?")
            params.append(signature_valid)
        if since_ms is not None:
            clauses.append("e.received_at_ms >= ?")
            params.append(since_ms)
        if until_ms is not None:
            clauses.append("e.received_at_ms <= ?")
            params.append(until_ms)
        if before_received_ms is not None and before_id is not None:
            clauses.append("(e.received_at_ms < ? OR (e.received_at_ms = ? AND e.id < ?))")
            params.extend([before_received_ms, before_received_ms, before_id])
        elif before_received_ms is not None:
            clauses.append("e.received_at_ms < ?")
            params.append(before_received_ms)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        # Clauses consist solely of static column predicates with '?' bind parameters.
        query = (
            "SELECT e.* FROM events e "  # noqa: S608
            f"{where_sql} "
            "ORDER BY e.received_at_ms DESC, e.id DESC LIMIT ?;"
        )
        params.append(clamped_limit)

        rows = self._engine.run_read(lambda conn: conn.execute(query, params).fetchall())
        return [self._row_to_event(r) for r in rows]

    def recover_stale_leases(
        self,
        *,
        now_ms: int | None = None,
        sync_orphan_grace_ms: int = 60_000,
    ) -> int:
        """Reset crashed 'delivering' leases and mark orphaned 'delivering_sync' rows failed."""
        ts = _now_ms() if now_ms is None else now_ms
        sync_cutoff = ts - max(5_000, sync_orphan_grace_ms)

        def _tx(conn: sqlite3.Connection) -> int:
            async_cur = conn.execute(
                """
                UPDATE events
                SET status = 'queued',
                    locked_until_ms = NULL,
                    lock_owner = NULL,
                    next_attempt_at_ms = ?,
                    updated_at_ms = ?
                WHERE status = 'delivering'
                  AND locked_until_ms IS NOT NULL
                  AND locked_until_ms <= ?;
                """,
                (ts, ts, ts),
            )
            sync_cur = conn.execute(
                """
                UPDATE events
                SET status = 'failed_sync',
                    last_error = COALESCE(
                        last_error,
                        'Orphaned synchronous delivery recovered after timeout/crash'
                    ),
                    updated_at_ms = ?
                WHERE status = 'delivering_sync'
                  AND updated_at_ms <= ?;
                """,
                (ts, sync_cutoff),
            )
            return async_cur.rowcount + sync_cur.rowcount

        return self._engine.run_write_tx(_tx)

    def claim_due_events(
        self,
        *,
        worker_id: str,
        limit: int = 20,
        lease_duration_ms: int = 30_000,
        now_ms: int | None = None,
    ) -> list[EventRecord]:
        """Atomically claim due queued/retry events for enabled endpoints."""
        ts = _now_ms() if now_ms is None else now_ms
        lease_until = ts + max(1000, lease_duration_ms)
        clamped_limit = max(1, min(limit, 100))

        def _tx(conn: sqlite3.Connection) -> list[sqlite3.Row]:
            candidate_rows = conn.execute(
                """
                SELECT e.id
                FROM events e
                JOIN endpoints ep ON ep.id = e.endpoint_id
                WHERE e.status IN ('queued', 'retry_scheduled')
                  AND (e.next_attempt_at_ms IS NULL OR e.next_attempt_at_ms <= ?)
                  AND ep.is_enabled = 1
                  AND (
                      ep.circuit_state != 'open'
                      OR ep.circuit_open_until_ms IS NULL
                      OR ep.circuit_open_until_ms <= ?
                  )
                ORDER BY e.next_attempt_at_ms ASC, e.received_at_ms ASC
                LIMIT ?;
                """,
                (ts, ts, clamped_limit),
            ).fetchall()
            if not candidate_rows:
                return []
            ids = [str(r["id"]) for r in candidate_rows]
            placeholders = ",".join("?" for _ in ids)
            conn.execute(
                f"""
                UPDATE events
                SET status = 'delivering',
                    locked_until_ms = ?,
                    lock_owner = ?,
                    updated_at_ms = ?
                WHERE id IN ({placeholders});
                """,  # noqa: S608 - placeholders string consists solely of '?' tokens
                [lease_until, worker_id, ts, *ids],
            )
            return conn.execute(
                f"SELECT * FROM events WHERE id IN ({placeholders}) ORDER BY received_at_ms ASC;",  # noqa: S608
                ids,
            ).fetchall()

        rows = self._engine.run_write_tx(_tx)
        return [self._row_to_event(r) for r in rows]

    def record_attempt_and_transition(
        self,
        attempt: DeliveryAttemptInput,
        *,
        new_event_status: EventStatus | None = None,
        next_attempt_at_ms: int | None = None,
        dead_letter_reason: str | None = None,
        now_ms: int | None = None,
    ) -> DeliveryAttemptRecord:
        """Persist delivery attempt and update parent event status atomically (INV-06, INV-12)."""
        ts = _now_ms() if now_ms is None else now_ms
        attempt_id = generate_id("dlv", now_ms=ts)
        resp_headers_json = (
            json.dumps([[k, v] for k, v in redact_headers(attempt.response_headers)])
            if attempt.response_headers is not None
            else None
        )
        truncated_excerpt = (
            attempt.response_body_excerpt[:_MAX_EXCERPT_BYTES]
            if attempt.response_body_excerpt is not None
            else None
        )

        def _tx(conn: sqlite3.Connection) -> sqlite3.Row:
            ev = conn.execute(
                "SELECT id, attempt_count, status FROM events WHERE id = ?;",
                (attempt.event_id,),
            ).fetchone()
            if ev is None:
                raise NotFoundError(f"Event {attempt.event_id!r} not found")

            max_row = conn.execute(
                "SELECT COALESCE(MAX(attempt_number), 0) AS max_num "
                "FROM delivery_attempts WHERE event_id = ?;",
                (attempt.event_id,),
            ).fetchone()
            next_seq = (int(max_row["max_num"]) if max_row is not None else 0) + 1
            effective_attempt_num = max(attempt.attempt_number, next_seq)

            conn.execute(
                """
                INSERT INTO delivery_attempts (
                    id, event_id, attempt_number, attempt_kind, destination_url,
                    is_production_target, request_started_at_ms, duration_ms,
                    response_status, response_headers_json, response_body_excerpt,
                    outcome, error_detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    attempt_id,
                    attempt.event_id,
                    effective_attempt_num,
                    attempt.attempt_kind,
                    attempt.destination_url,
                    1 if attempt.is_production_target else 0,
                    attempt.request_started_at_ms,
                    attempt.duration_ms,
                    attempt.response_status,
                    resp_headers_json,
                    truncated_excerpt,
                    attempt.outcome,
                    attempt.error_detail,
                ),
            )

            # Local/sandbox replay attempts never mutate production event state (INV-05/INV-06).
            if attempt.is_production_target and new_event_status is not None:
                delivered_ts = ts if new_event_status == "delivered" else None
                conn.execute(
                    """
                    UPDATE events
                    SET status = ?,
                        attempt_count = attempt_count + 1,
                        next_attempt_at_ms = ?,
                        locked_until_ms = NULL,
                        lock_owner = NULL,
                        dead_letter_reason = ?,
                        last_error = ?,
                        last_response_status = ?,
                        delivered_at_ms = COALESCE(?, delivered_at_ms),
                        updated_at_ms = ?
                    WHERE id = ?;
                    """,
                    (
                        new_event_status,
                        next_attempt_at_ms,
                        dead_letter_reason,
                        attempt.error_detail,
                        attempt.response_status,
                        delivered_ts,
                        ts,
                        attempt.event_id,
                    ),
                )

            row: sqlite3.Row | None = conn.execute(
                "SELECT * FROM delivery_attempts WHERE id = ?;", (attempt_id,)
            ).fetchone()
            assert row is not None
            return row

        row = self._engine.run_write_tx(_tx)
        return self._row_to_attempt(row)

    def prune(
        self,
        *,
        standard_cutoff_ms: int,
        dlq_cutoff_ms: int,
        audit_cutoff_ms: int | None = None,
        batch_size: int = 500,
        dry_run: bool = False,
    ) -> PruneStats:
        """Prune expired events and audit logs in bounded batches (INV-12)."""
        clamped_batch = max(1, min(batch_size, 5000))
        effective_audit_cutoff = dlq_cutoff_ms if audit_cutoff_ms is None else audit_cutoff_ms

        if dry_run:

            def _count(conn: sqlite3.Connection) -> PruneStats:
                std_row = conn.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM events
                    WHERE status IN ('delivered', 'rejected', 'failed_sync')
                      AND received_at_ms < ?;
                    """,
                    (standard_cutoff_ms,),
                ).fetchone()
                dlq_row = conn.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM events
                    WHERE status = 'dead_letter'
                      AND received_at_ms < ?;
                    """,
                    (dlq_cutoff_ms,),
                ).fetchone()
                aud_row = conn.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM audit_logs
                    WHERE created_at_ms < ?;
                    """,
                    (effective_audit_cutoff,),
                ).fetchone()
                return PruneStats(
                    standard_events_deleted=int(std_row["cnt"]) if std_row else 0,
                    dead_letter_events_deleted=int(dlq_row["cnt"]) if dlq_row else 0,
                    dry_run=True,
                    audit_logs_deleted=int(aud_row["cnt"]) if aud_row else 0,
                )

            return self._engine.run_read(_count)

        std_deleted = 0
        dlq_deleted = 0
        aud_deleted = 0

        while True:

            def _delete_std_batch(conn: sqlite3.Connection) -> int:
                rows = conn.execute(
                    """
                    SELECT id FROM events
                    WHERE status IN ('delivered', 'rejected', 'failed_sync')
                      AND received_at_ms < ?
                    LIMIT ?;
                    """,
                    (standard_cutoff_ms, clamped_batch),
                ).fetchall()
                if not rows:
                    return 0
                ids = [str(r["id"]) for r in rows]
                ph = ",".join("?" for _ in ids)
                conn.execute(f"DELETE FROM events_fts WHERE event_id IN ({ph});", ids)  # noqa: S608
                cur = conn.execute(f"DELETE FROM events WHERE id IN ({ph});", ids)  # noqa: S608
                return cur.rowcount

            removed = self._engine.run_write_tx(_delete_std_batch)
            std_deleted += removed
            if removed < clamped_batch:
                break

        while True:

            def _delete_dlq_batch(conn: sqlite3.Connection) -> int:
                rows = conn.execute(
                    """
                    SELECT id FROM events
                    WHERE status = 'dead_letter'
                      AND received_at_ms < ?
                    LIMIT ?;
                    """,
                    (dlq_cutoff_ms, clamped_batch),
                ).fetchall()
                if not rows:
                    return 0
                ids = [str(r["id"]) for r in rows]
                ph = ",".join("?" for _ in ids)
                conn.execute(f"DELETE FROM events_fts WHERE event_id IN ({ph});", ids)  # noqa: S608
                cur = conn.execute(f"DELETE FROM events WHERE id IN ({ph});", ids)  # noqa: S608
                return cur.rowcount

            removed = self._engine.run_write_tx(_delete_dlq_batch)
            dlq_deleted += removed
            if removed < clamped_batch:
                break

        while True:

            def _delete_audit_batch(conn: sqlite3.Connection) -> int:
                cur = conn.execute(
                    """
                    DELETE FROM audit_logs
                    WHERE id IN (
                        SELECT id FROM audit_logs
                        WHERE created_at_ms < ?
                        LIMIT ?
                    );
                    """,
                    (effective_audit_cutoff, clamped_batch),
                )
                return cur.rowcount

            removed = self._engine.run_write_tx(_delete_audit_batch)
            aud_deleted += removed
            if removed < clamped_batch:
                break

        if std_deleted > 0 or dlq_deleted > 0 or aud_deleted > 0:
            self._engine.run_write(lambda conn: conn.execute("PRAGMA incremental_vacuum(200);"))

        return PruneStats(
            standard_events_deleted=std_deleted,
            dead_letter_events_deleted=dlq_deleted,
            dry_run=False,
            audit_logs_deleted=aud_deleted,
        )

    def requeue_dead_letters(
        self,
        *,
        endpoint_id: str,
        max_events: int = 100,
        now_ms: int | None = None,
    ) -> list[str]:
        """Re-enqueue up to max_events dead_letter events for an endpoint back to queued."""
        ts = _now_ms() if now_ms is None else now_ms
        clamped = max(1, min(max_events, 500))

        def _tx(conn: sqlite3.Connection) -> list[str]:
            rows = conn.execute(
                """
                SELECT id FROM events
                WHERE endpoint_id = ? AND status = 'dead_letter'
                ORDER BY received_at_ms ASC
                LIMIT ?;
                """,
                (endpoint_id, clamped),
            ).fetchall()
            if not rows:
                return []
            ids = [str(r["id"]) for r in rows]
            ph = ",".join("?" for _ in ids)
            conn.execute(
                f"""
                UPDATE events
                SET status = 'queued',
                    attempt_count = 0,
                    next_attempt_at_ms = ?,
                    locked_until_ms = NULL,
                    lock_owner = NULL,
                    dead_letter_reason = NULL,
                    updated_at_ms = ?
                WHERE id IN ({ph});
                """,  # noqa: S608
                [ts, ts, *ids],
            )
            return ids

        return self._engine.run_write_tx(_tx)


def resolve_endpoint_identifiers(
    engine: SQLiteEngine,
    identifiers: Sequence[str],
) -> list[str]:
    """Resolve endpoint slugs or IDs to canonical endpoint IDs, rejecting unknown targets."""
    cleaned = [item.strip() for item in identifiers if item.strip()]
    if not cleaned:
        raise StorageError(
            "Scoped endpoint list must contain at least one valid endpoint slug or ID"
        )

    rows = engine.run_read(lambda conn: conn.execute("SELECT id, slug FROM endpoints;").fetchall())
    by_id = {str(r["id"]): str(r["id"]) for r in rows}
    by_slug = {str(r["slug"]).lower(): str(r["id"]) for r in rows}

    resolved: list[str] = []
    seen: set[str] = set()
    for token in cleaned:
        ep_id = by_id.get(token) or by_slug.get(token.lower())
        if ep_id is None:
            raise StorageError(f"Unknown endpoint slug or ID: {token!r}")
        if ep_id not in seen:
            seen.add(ep_id)
            resolved.append(ep_id)
    return resolved


class ApiTokenRepository:
    """SHA-256 hashed RBAC bearer token repository (INV-02, INV-09)."""

    def __init__(self, engine: SQLiteEngine) -> None:
        self._engine = engine

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> ApiTokenRecord:
        scoped_raw = row["scoped_endpoint_ids_json"]
        scoped = _parse_str_tuple_json(str(scoped_raw)) if scoped_raw is not None else None
        return ApiTokenRecord(
            id=str(row["id"]),
            name=str(row["name"]),
            token_prefix=str(row["token_prefix"]),
            token_sha256=str(row["token_sha256"]),
            role=cast(TokenRole, str(row["role"])),
            scoped_endpoint_ids=scoped,
            expires_at_ms=int(row["expires_at_ms"]) if row["expires_at_ms"] is not None else None,
            last_used_at_ms=(
                int(row["last_used_at_ms"]) if row["last_used_at_ms"] is not None else None
            ),
            revoked_at_ms=int(row["revoked_at_ms"]) if row["revoked_at_ms"] is not None else None,
            created_at_ms=int(row["created_at_ms"]),
        )

    def create(
        self,
        *,
        name: str,
        role: TokenRole,
        scoped_endpoint_ids: Sequence[str] | None = None,
        expires_at_ms: int | None = None,
        raw_token_override: str | None = None,
        now_ms: int | None = None,
    ) -> tuple[ApiTokenRecord, str]:
        clean_name = name.strip()
        if not clean_name:
            raise StorageError("Token name must not be empty")
        if role not in VALID_TOKEN_ROLES:
            raise StorageError(f"Invalid token role: {role!r}")

        if raw_token_override is not None:
            if not raw_token_override.startswith("hst_") or len(raw_token_override) < 36:
                raise StorageError("Custom raw token must start with 'hst_' and be >=36 chars")
            raw_token = raw_token_override
            token_prefix = raw_token[:12]
            token_sha256 = hash_api_token(raw_token)
        else:
            minted = generate_api_token()
            raw_token = minted.raw_token
            token_prefix = minted.token_prefix
            token_sha256 = minted.token_sha256

        ts = _now_ms() if now_ms is None else now_ms
        token_id = generate_id("tok", now_ms=ts)
        scoped_json = (
            json.dumps([eid.strip() for eid in scoped_endpoint_ids if eid.strip()])
            if scoped_endpoint_ids is not None
            else None
        )

        def _tx(conn: sqlite3.Connection) -> sqlite3.Row:
            conn.execute(
                """
                INSERT INTO api_tokens (
                    id, name, token_prefix, token_sha256, role,
                    scoped_endpoint_ids_json, expires_at_ms,
                    last_used_at_ms, revoked_at_ms, created_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?);
                """,
                (
                    token_id,
                    clean_name,
                    token_prefix,
                    token_sha256,
                    role,
                    scoped_json,
                    expires_at_ms,
                    ts,
                ),
            )
            row: sqlite3.Row | None = conn.execute(
                "SELECT * FROM api_tokens WHERE id = ?;", (token_id,)
            ).fetchone()
            assert row is not None
            return row

        row = self._engine.run_write_tx(_tx)
        return self._row_to_record(row), raw_token

    def authenticate(self, raw_token: str, *, now_ms: int | None = None) -> ApiTokenRecord | None:
        if not raw_token or not raw_token.startswith("hst_"):
            return None
        candidate_sha256 = hash_api_token(raw_token)
        ts = _now_ms() if now_ms is None else now_ms

        row = self._engine.run_read(
            lambda conn: conn.execute(
                "SELECT * FROM api_tokens WHERE token_sha256 = ?;",
                (candidate_sha256,),
            ).fetchone()
        )
        if row is None:
            return None
        if not constant_time_equal(str(row["token_sha256"]), candidate_sha256):
            return None
        if row["revoked_at_ms"] is not None:
            return None
        if row["expires_at_ms"] is not None and int(row["expires_at_ms"]) <= ts:
            return None

        token_id = str(row["id"])

        def _touch_tx(conn: sqlite3.Connection) -> bool:
            cur = conn.execute(
                """
                UPDATE api_tokens
                SET last_used_at_ms = ?
                WHERE id = ?
                  AND revoked_at_ms IS NULL
                  AND (expires_at_ms IS NULL OR expires_at_ms > ?);
                """,
                (ts, token_id, ts),
            )
            return cur.rowcount == 1

        if not self._engine.run_write_tx(_touch_tx):
            return None
        base_record = self._row_to_record(row)
        return ApiTokenRecord(
            id=base_record.id,
            name=base_record.name,
            token_prefix=base_record.token_prefix,
            token_sha256=base_record.token_sha256,
            role=base_record.role,
            scoped_endpoint_ids=base_record.scoped_endpoint_ids,
            expires_at_ms=base_record.expires_at_ms,
            last_used_at_ms=ts,
            revoked_at_ms=None,
            created_at_ms=base_record.created_at_ms,
        )

    def list_all(self) -> list[ApiTokenRecord]:
        rows = self._engine.run_read(
            lambda conn: conn.execute(
                "SELECT * FROM api_tokens ORDER BY created_at_ms DESC;"
            ).fetchall()
        )
        return [self._row_to_record(r) for r in rows]

    def revoke(self, token_id: str, *, now_ms: int | None = None) -> None:
        ts = _now_ms() if now_ms is None else now_ms

        def _tx(conn: sqlite3.Connection) -> None:
            cursor = conn.execute(
                "UPDATE api_tokens SET revoked_at_ms = COALESCE(revoked_at_ms, ?) WHERE id = ?;",
                (ts, token_id),
            )
            if cursor.rowcount == 0:
                raise NotFoundError(f"Token {token_id!r} not found")

        self._engine.run_write_tx(_tx)


class AuditLogRepository:
    """Append-only administrative audit log repository."""

    def __init__(self, engine: SQLiteEngine) -> None:
        self._engine = engine

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> AuditLogRecord:
        return AuditLogRecord(
            id=int(row["id"]),
            actor=str(row["actor"]),
            action=str(row["action"]),
            target_type=str(row["target_type"]),
            target_id=str(row["target_id"]),
            detail_json=str(row["detail_json"]),
            client_ip=str(row["client_ip"]),
            created_at_ms=int(row["created_at_ms"]),
        )

    def append(
        self,
        *,
        actor: str,
        action: str,
        target_type: str,
        target_id: str,
        detail: Mapping[str, Any] | None = None,
        client_ip: str = "",
        now_ms: int | None = None,
    ) -> AuditLogRecord:
        ts = _now_ms() if now_ms is None else now_ms
        detail_str = json.dumps(dict(detail) if detail else {}, separators=(",", ":"))

        def _tx(conn: sqlite3.Connection) -> sqlite3.Row:
            cursor = conn.execute(
                """
                INSERT INTO audit_logs (
                    actor, action, target_type, target_id, detail_json, client_ip, created_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (actor, action, target_type, target_id, detail_str, client_ip, ts),
            )
            row_id = cursor.lastrowid
            row: sqlite3.Row | None = conn.execute(
                "SELECT * FROM audit_logs WHERE id = ?;", (row_id,)
            ).fetchone()
            assert row is not None
            return row

        row = self._engine.run_write_tx(_tx)
        return self._row_to_record(row)

    def list_recent(self, *, limit: int = 50) -> list[AuditLogRecord]:
        clamped = max(1, min(limit, 500))
        rows = self._engine.run_read(
            lambda conn: conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?;",
                (clamped,),
            ).fetchall()
        )
        return [self._row_to_record(r) for r in rows]
