"""SQLite WAL storage package for HookSplit."""

from __future__ import annotations

from hooksplit.storage.engine import SQLiteEngine
from hooksplit.storage.fts import (
    DEFAULT_REDACTED_HEADERS,
    redact_headers,
    redact_payload_for_text_view,
    sanitize_fts5_query,
)
from hooksplit.storage.models import (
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
from hooksplit.storage.repositories import (
    ApiTokenRepository,
    AuditLogRepository,
    EndpointRepository,
    EventRepository,
    resolve_endpoint_identifiers,
)

__all__ = [
    "DEFAULT_REDACTED_HEADERS",
    "ApiTokenRecord",
    "ApiTokenRepository",
    "AttemptKind",
    "AttemptOutcome",
    "AuditLogRecord",
    "AuditLogRepository",
    "CircuitState",
    "DeliveryAttemptInput",
    "DeliveryAttemptRecord",
    "DeliveryMode",
    "EndpointCreateInput",
    "EndpointRecord",
    "EndpointRepository",
    "EndpointSecrets",
    "EndpointUpdateInput",
    "EndpointWithSecrets",
    "EventCreateInput",
    "EventRecord",
    "EventRepository",
    "EventStatus",
    "ProviderName",
    "PruneStats",
    "SQLiteEngine",
    "TokenRole",
    "redact_headers",
    "redact_payload_for_text_view",
    "resolve_endpoint_identifiers",
    "sanitize_fts5_query",
]
