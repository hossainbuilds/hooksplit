"""Discord Interactions Endpoint webhook adapter (Ed25519 + signed PING + interaction typing)."""

from __future__ import annotations

import json
from collections.abc import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from hooksplit.providers.base import (
    HandshakeDecision,
    HeaderMap,
    ProviderEventMetadata,
    VerificationResult,
)
from hooksplit.storage.models import EndpointSecrets, ProviderName

DEFAULT_DISCORD_TOLERANCE_SECONDS = 300

_DISCORD_INTERACTION_TYPES: Mapping[int, str] = {
    1: "ping",
    2: "application_command",
    3: "message_component",
    4: "application_command_autocomplete",
    5: "modal_submit",
}


def _load_ed25519_public_key(hex_str: str) -> Ed25519PublicKey | None:
    cleaned = hex_str.strip().lower()
    if len(cleaned) != 64 or any(c not in "0123456789abcdef" for c in cleaned):
        return None
    try:
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(cleaned))
    except ValueError:
        return None


def parse_discord_interaction_type(raw_body: bytes) -> int | None:
    """Return integer Discord interaction 'type' if body is a JSON object, else None."""
    if not raw_body:
        return None
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(parsed, dict):
        return None
    raw_type = parsed.get("type")
    if isinstance(raw_type, int) and not isinstance(raw_type, bool):
        return raw_type
    return None


class DiscordProviderAdapter:
    """Official Discord Interactions verifier checking Ed25519 over '{timestamp}{raw_body}'."""

    name: ProviderName = "discord"

    def __init__(self, *, tolerance_seconds: int = DEFAULT_DISCORD_TOLERANCE_SECONDS) -> None:
        self._tolerance_seconds = tolerance_seconds

    @staticmethod
    def _resolve_public_key_hex(secrets: EndpointSecrets) -> str | None:
        return secrets.public_key_hex or secrets.signing_secret

    def validate_secrets_config(
        self,
        secrets: EndpointSecrets,
        *,
        reject_invalid_sig: bool,
    ) -> str | None:
        raw_hex = self._resolve_public_key_hex(secrets)
        if not raw_hex:
            if reject_invalid_sig:
                return (
                    "Discord endpoints require secrets.public_key_hex "
                    "(64-character hex Ed25519 Application Public Key)"
                )
            return None
        if _load_ed25519_public_key(raw_hex) is None:
            return "Discord public_key_hex must be a valid 64-character hexadecimal Ed25519 key"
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
        if method != "POST":
            return None

        interaction_type = parse_discord_interaction_type(raw_body)
        if interaction_type != 1:
            return None

        # INV-07 / T-06: Discord sends negative-signature security probes on PING.
        # Signature MUST be verified before returning {"type": 1}.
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
                    "message": ver.error_message or "Discord Ed25519 verification failed",
                }
            }
            return HandshakeDecision(
                status_code=401,
                content_type="application/json",
                body=json.dumps(err_doc).encode("utf-8"),
            )

        return HandshakeDecision(
            status_code=200,
            content_type="application/json",
            body=b'{"type":1}',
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
        pub_hex = self._resolve_public_key_hex(secrets)
        if not pub_hex:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="secret_not_configured",
                error_message="Discord Ed25519 public_key_hex is not configured",
            )

        pub_key = _load_ed25519_public_key(pub_hex)
        if pub_key is None:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="invalid_public_key_config",
                error_message="Configured Discord public_key_hex is not a valid Ed25519 key",
            )

        sig_headers = headers.get_all("x-signature-ed25519")
        ts_headers = headers.get_all("x-signature-timestamp")
        if len(sig_headers) > 1 or len(ts_headers) > 1:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="ambiguous_duplicate_signature_header",
                error_message="Duplicate Discord signature or timestamp headers are not permitted",
            )

        sig_hex = sig_headers[0].strip().lower() if sig_headers else None
        ts_str = ts_headers[0].strip() if ts_headers else None
        if not sig_hex or not ts_str:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="missing_signature_header",
                error_message="Missing X-Signature-Ed25519 or X-Signature-Timestamp header",
            )

        if not ts_str.isdigit():
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="invalid_signature_timestamp",
                error_message="X-Signature-Timestamp must be a positive integer",
            )

        if len(sig_hex) != 128 or any(c not in "0123456789abcdef" for c in sig_hex):
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="malformed_signature_format",
                error_message="X-Signature-Ed25519 must be 128 hexadecimal characters (64 bytes)",
            )

        signed_message = ts_str.encode("ascii") + raw_body
        try:
            pub_key.verify(bytes.fromhex(sig_hex), signed_message)
        except InvalidSignature:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="signature_mismatch",
                error_message="Ed25519 signature did not match timestamp + raw request body",
            )

        ts_int = int(ts_str)
        if abs(now_epoch - ts_int) > self._tolerance_seconds:
            return VerificationResult(
                is_valid=False,
                status="invalid",
                error_code="signature_timestamp_expired",
                error_message=(
                    f"X-Signature-Timestamp outside {self._tolerance_seconds}s tolerance window"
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

        raw_id = parsed.get("id")
        ev_id = str(raw_id)[:128] if isinstance(raw_id, str) and raw_id else None
        raw_type = parsed.get("type")
        type_name = (
            _DISCORD_INTERACTION_TYPES.get(raw_type, f"interaction_type_{raw_type}")
            if isinstance(raw_type, int) and not isinstance(raw_type, bool)
            else None
        )
        data = parsed.get("data")
        if type_name and isinstance(data, dict) and isinstance(data.get("name"), str):
            type_name = f"{type_name}:{data['name']}"[:128]

        return ProviderEventMetadata(
            provider_event_id=ev_id,
            provider_event_type=type_name,
        )
