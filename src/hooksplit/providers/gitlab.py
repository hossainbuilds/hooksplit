"""GitLab webhook secret-token verification adapter."""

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


class GitLabProviderAdapter:
    """GitLab project/group webhook verifier checking X-Gitlab-Token."""

    name: ProviderName = "gitlab"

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
            return "GitLab endpoints require secrets.signing_secret (or secrets.verify_token)"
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
                error_message="GitLab secret token is not configured on this endpoint",
            )

        all_tok_headers = headers.get_all("x-gitlab-token")
        if len(all_tok_headers) > 1:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="ambiguous_duplicate_signature_header",
                error_message="Multiple X-Gitlab-Token headers are not permitted",
            )
        provided = all_tok_headers[0] if all_tok_headers else None
        if not provided:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="missing_secret_token_header",
                error_message="Missing X-Gitlab-Token header",
            )

        if not constant_time_equal(expected, provided):
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="secret_token_mismatch",
                error_message="X-Gitlab-Token did not match configured secret",
            )
        return VerificationResult(is_valid=True, status="valid")

    def extract_metadata(
        self,
        *,
        headers: HeaderMap,
        raw_body: bytes,
    ) -> ProviderEventMetadata:
        uuid_vals = headers.get_all("x-gitlab-event-uuid")
        event_uuid = uuid_vals[0] if uuid_vals else None
        event_vals = headers.get_all("x-gitlab-event")
        event_type: str | None = event_vals[0] if event_vals else None

        if raw_body:
            try:
                parsed = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = None
            if isinstance(parsed, dict) and event_type is None:
                raw_kind = parsed.get("object_kind") or parsed.get("event_name")
                if isinstance(raw_kind, str) and raw_kind:
                    event_type = raw_kind

        return ProviderEventMetadata(
            provider_event_id=event_uuid,
            provider_event_type=event_type,
        )
