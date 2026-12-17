"""Shopify webhook signature verification adapter (Base64 X-Shopify-Hmac-Sha256)."""

from __future__ import annotations

import base64
import binascii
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


class ShopifyProviderAdapter:
    """Official Shopify webhook verifier checking Base64-encoded HMAC-SHA256."""

    name: ProviderName = "shopify"

    def validate_secrets_config(
        self,
        secrets: EndpointSecrets,
        *,
        reject_invalid_sig: bool,
    ) -> str | None:
        if reject_invalid_sig and not secrets.signing_secret:
            return "Shopify endpoints require secrets.signing_secret (Shopify Client Secret)"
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
                error_message="Shopify Client Secret (signing_secret) is not configured",
            )

        all_sig_headers = headers.get_all("x-shopify-hmac-sha256")
        if len(all_sig_headers) > 1:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="ambiguous_duplicate_signature_header",
                error_message="Multiple X-Shopify-Hmac-Sha256 headers are not permitted",
            )
        provided_b64 = all_sig_headers[0].strip() if all_sig_headers else None
        if not provided_b64:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="missing_signature_header",
                error_message="Missing X-Shopify-Hmac-Sha256 header",
            )

        try:
            decoded_sig = base64.b64decode(provided_b64, validate=True)
        except (binascii.Error, ValueError):
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="malformed_signature_format",
                error_message="X-Shopify-Hmac-Sha256 is not valid Base64",
            )

        if len(decoded_sig) != 32:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="malformed_signature_format",
                error_message="X-Shopify-Hmac-Sha256 must decode to a 32-byte SHA-256 digest",
            )

        expected_digest = hmac.new(
            secrets.signing_secret.encode("utf-8"),
            raw_body,
            hashlib.sha256,
        ).digest()

        if not constant_time_equal(expected_digest, decoded_sig):
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="signature_mismatch",
                error_message="X-Shopify-Hmac-Sha256 digest did not match raw payload",
            )
        return VerificationResult(is_valid=True, status="valid")

    def extract_metadata(
        self,
        *,
        headers: HeaderMap,
        raw_body: bytes,
    ) -> ProviderEventMetadata:
        _ = raw_body
        webhook_id = headers.get("x-shopify-webhook-id")
        topic = headers.get("x-shopify-topic")
        return ProviderEventMetadata(
            provider_event_id=webhook_id.strip()[:128] if webhook_id else None,
            provider_event_type=topic.strip()[:128] if topic else None,
        )
