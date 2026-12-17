"""Slack Events & Interactivity webhook adapter (v0= HMAC-SHA256 + url_verification)."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping
from urllib.parse import parse_qs

from hooksplit.crypto import constant_time_equal
from hooksplit.providers.base import (
    HandshakeDecision,
    HeaderMap,
    ProviderEventMetadata,
    VerificationResult,
)
from hooksplit.storage.models import EndpointSecrets, ProviderName

DEFAULT_SLACK_TOLERANCE_SECONDS = 300
_MAX_SLACK_CHALLENGE_LEN = 512


class SlackProviderAdapter:
    """Official Slack verifier enforcing 'v0:{timestamp}:{raw_body}' HMAC-SHA256 and 300s window."""

    name: ProviderName = "slack"

    def __init__(self, *, tolerance_seconds: int = DEFAULT_SLACK_TOLERANCE_SECONDS) -> None:
        self._tolerance_seconds = tolerance_seconds

    def validate_secrets_config(
        self,
        secrets: EndpointSecrets,
        *,
        reject_invalid_sig: bool,
    ) -> str | None:
        if reject_invalid_sig and not secrets.signing_secret:
            return "Slack endpoints require secrets.signing_secret (Slack Signing Secret)"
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
        _ = query_params
        if method != "POST" or not raw_body:
            return None

        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None

        if not isinstance(parsed, dict) or parsed.get("type") != "url_verification":
            return None

        # INV-07 / T-06: Mandatory cryptographic verification BEFORE echoing Slack challenge.
        ver = self.verify(
            headers=headers,
            raw_body=raw_body,
            secrets=secrets,
            now_epoch=now_epoch,
        )
        if not ver.is_valid:
            err_doc = {
                "error": {
                    "code": ver.error_code or "invalid_signature",
                    "message": ver.error_message or "Slack url_verification signature failed",
                }
            }
            return HandshakeDecision(
                status_code=401,
                content_type="application/json",
                body=json.dumps(err_doc).encode("utf-8"),
            )

        challenge = parsed.get("challenge")
        if (
            not isinstance(challenge, str)
            or not challenge
            or len(challenge) > _MAX_SLACK_CHALLENGE_LEN
        ):
            return HandshakeDecision(
                status_code=400,
                content_type="application/json",
                body=(
                    b'{"error":{"code":"invalid_slack_challenge",'
                    b'"message":"Missing or invalid challenge field"}}'
                ),
            )

        return HandshakeDecision(
            status_code=200,
            content_type="application/json",
            body=json.dumps({"challenge": challenge}).encode("utf-8"),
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
        if not secrets.signing_secret:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="secret_not_configured",
                error_message="Slack Signing Secret (signing_secret) is not configured",
            )

        sig_headers = headers.get_all("x-slack-signature")
        ts_headers = headers.get_all("x-slack-request-timestamp")
        if len(sig_headers) > 1 or len(ts_headers) > 1:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="ambiguous_duplicate_signature_header",
                error_message="Duplicate Slack signature or timestamp headers are not permitted",
            )

        sig_header = sig_headers[0].strip() if sig_headers else None
        ts_str = ts_headers[0].strip() if ts_headers else None
        if not sig_header or not ts_str:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="missing_signature_header",
                error_message="Missing X-Slack-Signature or X-Slack-Request-Timestamp header",
            )

        if not ts_str.isdigit():
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="invalid_signature_timestamp",
                error_message="X-Slack-Request-Timestamp must be a positive integer",
            )

        if not sig_header.lower().startswith("v0="):
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="malformed_signature_prefix",
                error_message="X-Slack-Signature must start with 'v0='",
            )

        provided_hex = sig_header[3:].lower()
        if len(provided_hex) != 64 or any(c not in "0123456789abcdef" for c in provided_hex):
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="malformed_signature_format",
                error_message="X-Slack-Signature digest must be 64 hexadecimal characters",
            )

        basestring = b"v0:" + ts_str.encode("ascii") + b":" + raw_body
        expected_hex = hmac.new(
            secrets.signing_secret.encode("utf-8"),
            basestring,
            hashlib.sha256,
        ).hexdigest()

        if not constant_time_equal(expected_hex, provided_hex):
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="signature_mismatch",
                error_message="X-Slack-Signature digest did not match raw payload",
            )

        ts_int = int(ts_str)
        if abs(now_epoch - ts_int) > self._tolerance_seconds:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="signature_timestamp_expired",
                error_message=(
                    f"X-Slack-Request-Timestamp outside {self._tolerance_seconds}s window"
                ),
            )

        return VerificationResult(is_valid=True, status="valid")

    def extract_metadata(
        self,
        *,
        headers: HeaderMap,
        raw_body: bytes,
    ) -> ProviderEventMetadata:
        if not raw_body:
            return ProviderEventMetadata()

        content_type = (headers.get("content-type") or "").lower()
        try:
            decoded = raw_body.decode("utf-8")
        except UnicodeDecodeError:
            return ProviderEventMetadata()

        if "application/x-www-form-urlencoded" in content_type:
            form = parse_qs(decoded, keep_blank_values=False)
            payload_list = form.get("payload")
            if payload_list:
                try:
                    p_obj = json.loads(payload_list[0])
                except json.JSONDecodeError:
                    p_obj = None
                if isinstance(p_obj, dict):
                    trig = p_obj.get("trigger_id")
                    ptype = p_obj.get("type")
                    return ProviderEventMetadata(
                        provider_event_id=str(trig)[:128] if isinstance(trig, str) else None,
                        provider_event_type=str(ptype)[:128] if isinstance(ptype, str) else None,
                    )
            cmd_list = form.get("command")
            if cmd_list:
                trig_list = form.get("trigger_id", [])
                return ProviderEventMetadata(
                    provider_event_id=trig_list[0][:128] if trig_list else None,
                    provider_event_type=f"slash_command:{cmd_list[0]}"[:128],
                )
            return ProviderEventMetadata()

        try:
            parsed = json.loads(decoded)
        except json.JSONDecodeError:
            return ProviderEventMetadata()
        if not isinstance(parsed, dict):
            return ProviderEventMetadata()

        ev_id = parsed.get("event_id")
        inner_ev = parsed.get("event")
        ev_type = (
            inner_ev.get("type")
            if isinstance(inner_ev, dict) and isinstance(inner_ev.get("type"), str)
            else parsed.get("type")
        )
        return ProviderEventMetadata(
            provider_event_id=str(ev_id)[:128] if isinstance(ev_id, str) else None,
            provider_event_type=str(ev_type)[:128] if isinstance(ev_type, str) else None,
        )
