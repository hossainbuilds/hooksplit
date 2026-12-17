"""Meta WhatsApp Cloud API webhook adapter (GET hub.challenge + POST X-Hub-Signature-256)."""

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

_MAX_CHALLENGE_LEN = 512


class WhatsAppProviderAdapter:
    """Official Meta WhatsApp Cloud API webhook verifier and GET challenge responder."""

    name: ProviderName = "whatsapp"

    def validate_secrets_config(
        self,
        secrets: EndpointSecrets,
        *,
        reject_invalid_sig: bool,
    ) -> str | None:
        if reject_invalid_sig and not secrets.signing_secret:
            return (
                "WhatsApp endpoints require secrets.signing_secret (Meta App Secret) "
                "for X-Hub-Signature-256 verification"
            )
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
        _ = (headers, raw_body, now_epoch)
        if method != "GET":
            return None

        mode = query_params.get("hub.mode", "")
        provided_token = query_params.get("hub.verify_token", "")
        challenge = query_params.get("hub.challenge", "")

        if (
            mode != "subscribe"
            or not secrets.verify_token
            or not provided_token
            or not constant_time_equal(secrets.verify_token, provided_token)
        ):
            return HandshakeDecision(
                status_code=403,
                content_type="application/json",
                body=(
                    b'{"error":{"code":"whatsapp_handshake_failed",'
                    b'"message":"Invalid hub.mode or hub.verify_token"}}'
                ),
            )

        if len(challenge) > _MAX_CHALLENGE_LEN:
            return HandshakeDecision(
                status_code=400,
                content_type="application/json",
                body=(
                    b'{"error":{"code":"invalid_hub_challenge",'
                    b'"message":"hub.challenge exceeds maximum allowed length"}}'
                ),
            )

        # INV-11 / T-10: Return plain text with nosniff + restrictive CSP to prevent reflected XSS.
        return HandshakeDecision(
            status_code=200,
            content_type="text/plain; charset=utf-8",
            body=challenge.encode("utf-8"),
            headers={"Content-Security-Policy": "default-src 'none'"},
        )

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
                error_message="WhatsApp Meta App Secret (signing_secret) is not configured",
            )

        all_sig_headers = headers.get_all("x-hub-signature-256")
        if len(all_sig_headers) > 1:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="ambiguous_duplicate_signature_header",
                error_message="Multiple X-Hub-Signature-256 headers are not permitted",
            )
        sig_header = all_sig_headers[0].strip() if all_sig_headers else None
        if not sig_header:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="missing_signature_header",
                error_message="Missing X-Hub-Signature-256 header",
            )

        if not sig_header.lower().startswith("sha256="):
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="malformed_signature_prefix",
                error_message="X-Hub-Signature-256 must start with 'sha256='",
            )

        provided_hex = sig_header[7:].lower()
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
        _ = headers
        if not raw_body:
            return ProviderEventMetadata()
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return ProviderEventMetadata()
        if not isinstance(parsed, dict):
            return ProviderEventMetadata()

        entries = parsed.get("entry")
        if not isinstance(entries, list) or not entries or not isinstance(entries[0], dict):
            return ProviderEventMetadata()
        changes = entries[0].get("changes")
        if not isinstance(changes, list) or not changes or not isinstance(changes[0], dict):
            return ProviderEventMetadata()

        change = changes[0]
        field_name = change.get("field")
        val = change.get("value")
        if isinstance(val, dict):
            messages = val.get("messages")
            if isinstance(messages, list) and messages and isinstance(messages[0], dict):
                msg = messages[0]
                msg_id = msg.get("id")
                msg_type = msg.get("type", "unknown")
                return ProviderEventMetadata(
                    provider_event_id=str(msg_id)[:128] if isinstance(msg_id, str) else None,
                    provider_event_type=f"message.{msg_type}"[:128],
                )
            statuses = val.get("statuses")
            if isinstance(statuses, list) and statuses and isinstance(statuses[0], dict):
                st = statuses[0]
                st_id = st.get("id")
                st_name = st.get("status", "unknown")
                return ProviderEventMetadata(
                    provider_event_id=str(st_id)[:128] if isinstance(st_id, str) else None,
                    provider_event_type=f"status.{st_name}"[:128],
                )

        return ProviderEventMetadata(
            provider_event_type=str(field_name)[:128] if isinstance(field_name, str) else None
        )
