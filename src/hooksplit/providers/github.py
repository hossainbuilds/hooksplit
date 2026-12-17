"""GitHub webhook signature verification adapter (X-Hub-Signature-256)."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping

from hooksplit.crypto import constant_time_equal
from hooksplit.providers.base import (
    HandshakeDecision,
    HeaderMap,
    ProviderEventMetadata,
    VerificationResult,
)
from hooksplit.storage.models import EndpointSecrets, ProviderName


class GitHubProviderAdapter:
    """Official GitHub webhook verifier checking X-Hub-Signature-256: sha256=<hex>."""

    name: ProviderName = "github"

    def validate_secrets_config(
        self,
        secrets: EndpointSecrets,
        *,
        reject_invalid_sig: bool,
    ) -> str | None:
        if reject_invalid_sig and not secrets.signing_secret:
            return "GitHub endpoints require secrets.signing_secret"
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
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="secret_not_configured",
                error_message="GitHub signing_secret is not configured on this endpoint",
            )

        all_sig_headers = headers.get_all("x-hub-signature-256")
        if len(all_sig_headers) > 1:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="ambiguous_duplicate_signature_header",
                error_message="Multiple X-Hub-Signature-256 headers are not permitted",
            )
        sig_header = all_sig_headers[0] if all_sig_headers else None
        if not sig_header:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="missing_signature_header",
                error_message="Missing X-Hub-Signature-256 header",
            )

        cleaned = sig_header.strip()
        if not cleaned.lower().startswith("sha256="):
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="malformed_signature_prefix",
                error_message="X-Hub-Signature-256 must start with 'sha256='",
            )

        provided_hex = cleaned[7:].lower()
        if len(provided_hex) != 64 or any(c not in "0123456789abcdef" for c in provided_hex):
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="malformed_signature_format",
                error_message="X-Hub-Signature-256 digest must be 64 hexadecimal characters",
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
                error_message="X-Hub-Signature-256 digest did not match raw payload",
            )
        return VerificationResult(is_valid=True, status="valid")

    def extract_metadata(
        self,
        *,
        headers: HeaderMap,
        raw_body: bytes,
    ) -> ProviderEventMetadata:
        _ = raw_body
        delivery_id = headers.get("x-github-delivery")
        event_type = headers.get("x-github-event")
        return ProviderEventMetadata(
            provider_event_id=delivery_id.strip()[:128] if delivery_id else None,
            provider_event_type=event_type.strip()[:128] if event_type else None,
        )
