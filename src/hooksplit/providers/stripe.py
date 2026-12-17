"""Stripe webhook signature verification adapter (Stripe-Signature t=...,v1=...)."""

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

DEFAULT_STRIPE_TOLERANCE_SECONDS = 300


class StripeProviderAdapter:
    """Official Stripe verifier enforcing HMAC-SHA256 over '{t}.{raw_body}' and 300s window."""

    name: ProviderName = "stripe"

    def __init__(self, *, tolerance_seconds: int = DEFAULT_STRIPE_TOLERANCE_SECONDS) -> None:
        self._tolerance_seconds = tolerance_seconds

    def validate_secrets_config(
        self,
        secrets: EndpointSecrets,
        *,
        reject_invalid_sig: bool,
    ) -> str | None:
        if reject_invalid_sig and not secrets.signing_secret:
            return "Stripe endpoints require secrets.signing_secret (e.g. whsec_...)"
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
        if not secrets.signing_secret:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="secret_not_configured",
                error_message="Stripe signing_secret is not configured on this endpoint",
            )

        all_sig_headers = headers.get_all("stripe-signature")
        if len(all_sig_headers) > 1:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="ambiguous_duplicate_signature_header",
                error_message="Multiple Stripe-Signature headers are not permitted",
            )
        sig_header = all_sig_headers[0] if all_sig_headers else None
        if not sig_header:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="missing_signature_header",
                error_message="Missing Stripe-Signature header",
            )

        timestamp_str: str | None = None
        v1_signatures: list[str] = []
        for item in sig_header.split(","):
            key, sep, val = item.strip().partition("=")
            if not sep or not val:
                continue
            if key == "t" and timestamp_str is None:
                timestamp_str = val.strip()
            elif key == "v1":
                v1_signatures.append(val.strip().lower())

        if timestamp_str is None or not v1_signatures:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="malformed_signature_header",
                error_message=(
                    "Stripe-Signature must include t=<timestamp> and at least one v1=<hex>"
                ),
            )

        if not timestamp_str.isdigit():
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="invalid_signature_timestamp",
                error_message="Stripe-Signature timestamp 't' is not a valid integer",
            )

        ts_int = int(timestamp_str)
        signed_payload = timestamp_str.encode("ascii") + b"." + raw_body
        expected_hex = hmac.new(
            secrets.signing_secret.encode("utf-8"),
            signed_payload,
            hashlib.sha256,
        ).hexdigest()

        # Check all v1 signatures (Stripe sends multiple during key rotation) without early exit.
        matched = False
        for candidate in v1_signatures[:8]:
            if len(candidate) == 64 and constant_time_equal(expected_hex, candidate):
                matched = True

        if not matched:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="signature_mismatch",
                error_message="No Stripe-Signature v1 digest matched raw request payload",
            )

        if abs(now_epoch - ts_int) > self._tolerance_seconds:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="signature_timestamp_expired",
                error_message=(
                    f"Stripe-Signature timestamp outside {self._tolerance_seconds}s window"
                ),
            )

        return VerificationResult(is_valid=True, status="valid")

    def extract_metadata(
        self,
        *,
        headers: HeaderMap,
        raw_body: bytes,
    ) -> ProviderEventMetadata:
        _ = headers
        if not raw_body:
            return ProviderEventMetadata()
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return ProviderEventMetadata()
        if not isinstance(parsed, dict):
            return ProviderEventMetadata()
        ev_id = parsed.get("id")
        ev_type = parsed.get("type")
        return ProviderEventMetadata(
            provider_event_id=str(ev_id)[:128] if isinstance(ev_id, str) and ev_id else None,
            provider_event_type=str(ev_type)[:128]
            if isinstance(ev_type, str) and ev_type
            else None,
        )
