"""Typed storage records and inputs matching DATABASE_DESIGN.md."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

ProviderName = Literal[
    "generic",
    "stripe",
    "github",
    "gitlab",
    "whatsapp",
    "telegram",
    "discord",
    "shopify",
    "slack",
]

DeliveryMode = Literal[
    "async_queue",
    "sync_passthrough",
    "discord_auto_defer",
]

CircuitState = Literal["closed", "open", "half_open"]

EventStatus = Literal[
    "queued",
    "delivering",
    "delivering_sync",
    "retry_scheduled",
    "delivered",
    "dead_letter",
    "failed_sync",
    "rejected",
]

AttemptKind = Literal["scheduled", "sync_passthrough", "manual_replay"]

AttemptOutcome = Literal[
    "success",
    "http_error",
    "timeout",
    "network_error",
    "ssrf_blocked",
]

TokenRole = Literal["admin", "operator", "tap", "metrics", "mcp_local"]

VALID_PROVIDERS: frozenset[str] = frozenset(
    {"generic", "stripe", "github", "gitlab", "whatsapp", "telegram", "discord", "shopify", "slack"}
)
VALID_DELIVERY_MODES: frozenset[str] = frozenset(
    {"async_queue", "sync_passthrough", "discord_auto_defer"}
)
VALID_TOKEN_ROLES: frozenset[str] = frozenset({"admin", "operator", "tap", "metrics", "mcp_local"})


@dataclass(frozen=True, slots=True)
class EndpointSecrets:
    """Plaintext endpoint secrets held strictly in memory; masked in repr (INV-09)."""

    signing_secret: str | None = field(default=None, repr=False)
    verify_token: str | None = field(default=None, repr=False)
    public_key_hex: str | None = field(default=None, repr=False)
    downstream_signing_secret: str | None = field(default=None, repr=False)

    def configured_keys(self) -> tuple[str, ...]:
        """Return names of non-empty secret slots safe for API/UI metadata display."""
        keys: list[str] = []
        if self.signing_secret:
            keys.append("signing_secret")
        if self.verify_token:
            keys.append("verify_token")
        if self.public_key_hex:
            keys.append("public_key_hex")
        if self.downstream_signing_secret:
            keys.append("downstream_signing_secret")
        return tuple(keys)

    def to_dict(self) -> dict[str, str | None]:
        return {
            "signing_secret": self.signing_secret,
            "verify_token": self.verify_token,
            "public_key_hex": self.public_key_hex,
            "downstream_signing_secret": self.downstream_signing_secret,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EndpointSecrets:
        def _clean(val: Any) -> str | None:
            if val is None:
                return None
            text = str(val)
            return text if text else None

        return cls(
            signing_secret=_clean(data.get("signing_secret")),
            verify_token=_clean(data.get("verify_token")),
            public_key_hex=_clean(data.get("public_key_hex")),
            downstream_signing_secret=_clean(data.get("downstream_signing_secret")),
        )


@dataclass(frozen=True, slots=True)
class EndpointCreateInput:
    slug: str
    name: str
    provider: ProviderName
    target_url: str
    secrets: EndpointSecrets = field(default_factory=EndpointSecrets)
    delivery_mode: DeliveryMode = "async_queue"
    reject_invalid_sig: bool = True
    max_attempts: int = 8
    timeout_ms: int | None = None
    concurrency_limit: int = 5
    retry_on_4xx: bool = False
    rate_limit_rps: int = 100
    redact_headers: tuple[str, ...] = (
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-telegram-bot-api-secret-token",
    )
    redact_json_paths: tuple[str, ...] = ()
    is_enabled: bool = True


@dataclass(frozen=True, slots=True)
class EndpointUpdateInput:
    name: str | None = None
    target_url: str | None = None
    delivery_mode: DeliveryMode | None = None
    secrets: EndpointSecrets | None = None
    reject_invalid_sig: bool | None = None
    max_attempts: int | None = None
    timeout_ms: int | None = None
    concurrency_limit: int | None = None
    retry_on_4xx: bool | None = None
    rate_limit_rps: int | None = None
    redact_headers: tuple[str, ...] | None = None
    redact_json_paths: tuple[str, ...] | None = None
    is_enabled: bool | None = None


@dataclass(frozen=True, slots=True)
class EndpointRecord:
    id: str
    slug: str
    name: str
    provider: ProviderName
    delivery_mode: DeliveryMode
    target_url: str
    secrets_configured: tuple[str, ...]
    reject_invalid_sig: bool
    max_attempts: int
    timeout_ms: int
    concurrency_limit: int
    retry_on_4xx: bool
    rate_limit_rps: int
    redact_headers: tuple[str, ...]
    redact_json_paths: tuple[str, ...]
    circuit_state: CircuitState
    consecutive_failures: int
    circuit_open_until_ms: int | None
    is_enabled: bool
    created_at_ms: int
    updated_at_ms: int


@dataclass(frozen=True, slots=True)
class EndpointWithSecrets:
    """Internal ingestion bundle pairing endpoint config with decrypted in-memory secrets."""

    endpoint: EndpointRecord
    secrets: EndpointSecrets = field(repr=False)


@dataclass(frozen=True, slots=True)
class EventCreateInput:
    endpoint_id: str
    provider: ProviderName
    http_method: str
    query_string: str
    headers: tuple[tuple[str, str], ...]
    raw_body: bytes
    signature_valid: int
    status: EventStatus
    provider_event_id: str | None = None
    provider_event_type: str | None = None
    signature_error: str | None = None
    next_attempt_at_ms: int | None = None
    redact_headers: tuple[str, ...] = ()
    redact_json_paths: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class EventRecord:
    id: str
    endpoint_id: str
    provider: ProviderName
    provider_event_id: str | None
    provider_event_type: str | None
    http_method: str
    query_string: str
    headers: tuple[tuple[str, str], ...]
    raw_body: bytes
    body_size_bytes: int
    body_sha256: str
    signature_valid: int
    signature_error: str | None
    status: EventStatus
    attempt_count: int
    next_attempt_at_ms: int | None
    locked_until_ms: int | None
    lock_owner: str | None
    dead_letter_reason: str | None
    last_error: str | None
    last_response_status: int | None
    received_at_ms: int
    delivered_at_ms: int | None
    updated_at_ms: int


@dataclass(frozen=True, slots=True)
class DeliveryAttemptInput:
    event_id: str
    attempt_number: int
    attempt_kind: AttemptKind
    destination_url: str
    is_production_target: bool
    request_started_at_ms: int
    duration_ms: int
    outcome: AttemptOutcome
    response_status: int | None = None
    response_headers: tuple[tuple[str, str], ...] | None = None
    response_body_excerpt: bytes | None = None
    error_detail: str | None = None


@dataclass(frozen=True, slots=True)
class DeliveryAttemptRecord:
    id: str
    event_id: str
    attempt_number: int
    attempt_kind: AttemptKind
    destination_url: str
    is_production_target: bool
    request_started_at_ms: int
    duration_ms: int
    response_status: int | None
    response_headers: tuple[tuple[str, str], ...] | None
    response_body_excerpt: bytes | None
    outcome: AttemptOutcome
    error_detail: str | None


@dataclass(frozen=True, slots=True)
class ApiTokenRecord:
    id: str
    name: str
    token_prefix: str
    token_sha256: str
    role: TokenRole
    scoped_endpoint_ids: tuple[str, ...] | None
    expires_at_ms: int | None
    last_used_at_ms: int | None
    revoked_at_ms: int | None
    created_at_ms: int


@dataclass(frozen=True, slots=True)
class AuditLogRecord:
    id: int
    actor: str
    action: str
    target_type: str
    target_id: str
    detail_json: str
    client_ip: str
    created_at_ms: int


@dataclass(frozen=True, slots=True)
class PruneStats:
    standard_events_deleted: int
    dead_letter_events_deleted: int
    dry_run: bool
    audit_logs_deleted: int = 0
