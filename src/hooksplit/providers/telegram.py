"""Telegram Bot API webhook secret-token verification adapter."""

from __future__ import annotations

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

_TELEGRAM_UPDATE_KEYS = (
    "message",
    "edited_message",
    "channel_post",
    "edited_channel_post",
    "business_connection",
    "business_message",
    "callback_query",
    "inline_query",
    "chosen_inline_result",
    "shipping_query",
    "pre_checkout_query",
    "poll",
    "poll_answer",
    "my_chat_member",
    "chat_member",
    "chat_join_request",
)


class TelegramProviderAdapter:
    """Official Telegram Bot API verifier checking X-Telegram-Bot-Api-Secret-Token."""

    name: ProviderName = "telegram"

    @staticmethod
    def _expected_token(secrets: EndpointSecrets) -> str | None:
        return secrets.signing_secret or secrets.verify_token

    def validate_secrets_config(
        self,
        secrets: EndpointSecrets,
        *,
        reject_invalid_sig: bool,
    ) -> str | None:
        if reject_invalid_sig and not self._expected_token(secrets):
            return "Telegram endpoints require secrets.signing_secret (or secrets.verify_token)"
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
        _ = (raw_body, now_epoch)
        expected = self._expected_token(secrets)
        if not expected:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="secret_not_configured",
                error_message="Telegram secret_token is not configured on this endpoint",
            )

        all_tok_headers = headers.get_all("x-telegram-bot-api-secret-token")
        if len(all_tok_headers) > 1:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="ambiguous_duplicate_signature_header",
                error_message="Multiple X-Telegram-Bot-Api-Secret-Token headers are not permitted",
            )
        provided = all_tok_headers[0] if all_tok_headers else None
        if not provided:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="missing_secret_token_header",
                error_message="Missing X-Telegram-Bot-Api-Secret-Token header",
            )

        if not constant_time_equal(expected, provided):
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="secret_token_mismatch",
                error_message="X-Telegram-Bot-Api-Secret-Token did not match configured secret",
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

        raw_id = parsed.get("update_id")
        update_id = (
            str(raw_id) if isinstance(raw_id, int) and not isinstance(raw_id, bool) else None
        )
        update_type: str | None = None
        for key in _TELEGRAM_UPDATE_KEYS:
            if key in parsed:
                update_type = key
                break
        return ProviderEventMetadata(
            provider_event_id=update_id,
            provider_event_type=update_type,
        )
