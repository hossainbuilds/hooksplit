"""Provider adapter protocol and shared header utilities (INV-01, INV-02)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal, Protocol

from hooksplit.storage.models import EndpointSecrets, ProviderName

SignatureStatus = Literal["valid", "invalid", "not_configured"]


@dataclass(frozen=True, slots=True)
class HandshakeDecision:
    """Immediate HTTP response for a provider setup challenge (e.g. GET hub.challenge)."""

    status_code: int
    body: bytes
    content_type: str = "text/plain; charset=utf-8"
    headers: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Outcome of raw-byte cryptographic signature or secret-token verification."""

    is_valid: bool
    status: SignatureStatus
    error_code: str | None = None
    error_message: str | None = None

    @property
    def db_flag(self) -> int:
        """Map status to SQLite events.signature_valid (-1, 0, 1)."""
        if self.status == "valid":
            return 1
        if self.status == "not_configured":
            return -1
        return 0


@dataclass(frozen=True, slots=True)
class ProviderEventMetadata:
    """Optional non-authoritative metadata extracted after verification passes."""

    provider_event_id: str | None = None
    provider_event_type: str | None = None


class HeaderMap:
    """Case-insensitive view over raw (name, value) HTTP header pairs."""

    def __init__(self, pairs: Sequence[tuple[str, str]]) -> None:
        self._pairs = tuple(pairs)
        by_lower: dict[str, list[str]] = {}
        for key, value in self._pairs:
            by_lower.setdefault(key.strip().lower(), []).append(value)
        self._by_lower = by_lower

    @property
    def pairs(self) -> tuple[tuple[str, str], ...]:
        return self._pairs

    def get(self, name: str) -> str | None:
        values = self._by_lower.get(name.strip().lower())
        return values[0] if values else None

    def get_all(self, name: str) -> tuple[str, ...]:
        values = self._by_lower.get(name.strip().lower())
        return tuple(values) if values else ()


class ProviderAdapter(Protocol):
    """Contract implemented by every webhook provider integration."""

    name: ProviderName

    def validate_secrets_config(
        self,
        secrets: EndpointSecrets,
        *,
        reject_invalid_sig: bool,
    ) -> str | None:
        """Return an error message if required secrets are missing when enforcement is enabled."""
        ...

    def handle_handshake(
        self,
        *,
        method: str,
        query_params: Mapping[str, str],
        headers: HeaderMap,
        raw_body: bytes,
        secrets: EndpointSecrets,
        now_epoch: int,
    ) -> HandshakeDecision | None:
        """Inspect request and return an inline HandshakeDecision if it is a setup challenge."""
        ...

    def verify(
        self,
        *,
        headers: HeaderMap,
        raw_body: bytes,
        secrets: EndpointSecrets,
        now_epoch: int,
    ) -> VerificationResult:
        """Verify cryptographic authenticity against unmodified raw_body bytes (INV-01, INV-02)."""
        ...

    def extract_metadata(
        self,
        *,
        headers: HeaderMap,
        raw_body: bytes,
    ) -> ProviderEventMetadata:
        """Extract provider idempotency ID and event type without throwing on malformed payloads."""
        ...
