"""Generic HTTP webhook adapter (optional HMAC-SHA256 verification)."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping

from hooksplit.crypto import constant_time_equal
from hooksplit.providers.base import (
    HandshakeDecision,
    HeaderMap,
    ProviderEventMetadata,
    VerificationResult,
)
from hooksplit.storage.models import EndpointSecrets, ProviderName

_GENERIC_SIG_HEADERS = (
    "x-hooksplit-signature",
    "x-webhook-signature",
    "x-signature-256",
    "x-hub-signature-256",
)


class GenericProviderAdapter:
    """Generic webhook adapter supporting open capture or HMAC-SHA256 verification."""

    name: ProviderName = "generic"

    def validate_secrets_config(
        self,
        secrets: EndpointSecrets,
        *,
        reject_invalid_sig: bool,
    ) -> str | None:
        # Generic endpoints legitimately allow open capture when signing_secret is omitted.
        _ = (secrets, reject_invalid_sig)
        return None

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
        _ = (method, query_params, headers, raw_body, secrets, now_epoch)
        return None

    def verify(
        self,
        *,
        headers: HeaderMap,
        raw_body: bytes,
        secrets: EndpointSecrets,
        now_epoch: int,
    ) -> VerificationResult:
        _ = now_epoch
        if not secrets.signing_secret:
            return VerificationResult(is_valid=True, status="not_configured")

        matched_headers: list[str] = []
        for candidate_name in _GENERIC_SIG_HEADERS:
            for val in headers.get_all(candidate_name):
                matched_headers.append(val.strip())

        if len(matched_headers) > 1:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="ambiguous_duplicate_signature_header",
                error_message="Multiple signature headers present in request",
            )

        header_value = matched_headers[0] if matched_headers else None
        if not header_value:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="missing_signature_header",
                error_message="Expected HMAC-SHA256 signature header (e.g. X-HookSplit-Signature)",
            )

        provided_hex = (
            header_value[7:] if header_value.lower().startswith("sha256=") else header_value
        ).lower()
        if len(provided_hex) != 64 or any(c not in "0123456789abcdef" for c in provided_hex):
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="malformed_signature_format",
                error_message="Signature must be a 64-character hexadecimal SHA-256 digest",
            )

        expected_hex = hmac.new(
            secrets.signing_secret.encode("utf-8"),
            raw_body,
            hashlib.sha256,
        ).hexdigest()

        if not constant_time_equal(expected_hex, provided_hex):
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="signature_mismatch",
                error_message="HMAC-SHA256 signature did not match raw payload",
            )
        return VerificationResult(is_valid=True, status="valid")

    def extract_metadata(
        self,
        *,
        headers: HeaderMap,
        raw_body: bytes,
    ) -> ProviderEventMetadata:
        event_id = (
            headers.get("x-webhook-id") or headers.get("x-event-id") or headers.get("x-request-id")
        )
        event_type = headers.get("x-webhook-event") or headers.get("x-event-type")
        if (event_id is None or event_type is None) and raw_body:
            try:
                parsed = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = None
            if isinstance(parsed, dict):
                if event_id is None and isinstance(parsed.get("id"), (str, int)):
                    event_id = str(parsed["id"])[:128]
                if event_type is None and isinstance(parsed.get("type"), str):
                    event_type = parsed["type"][:128]
                elif event_type is None and isinstance(parsed.get("event"), str):
                    event_type = parsed["event"][:128]
        return ProviderEventMetadata(
            provider_event_id=event_id[:128] if event_id else None,
            provider_event_type=event_type[:128] if event_type else None,
        )
