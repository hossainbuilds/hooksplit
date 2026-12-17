"""Unit tests for structured JSON/console log secret scrubbing (INV-09, T-16)."""

from __future__ import annotations

import io
import json

from hooksplit.logging_config import configure_logging


def test_json_and_console_loggers_scrub_secrets_in_messages_fields_and_tracebacks() -> None:
    raw_secrets = (
        "secret_fernet_key_12345",
        "hst_abcdefghijklmnopqrstuvwxyz123456",
        "gAAAAABsession_cookie_value_999",
        "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "whsec_stripe_secret_key_998877",
        "ghp_1234567890abcdefghijklmnop",
        "my_raw_field_signing_secret",
        "my_nested_api_token_val",
    )

    msg = (
        f"Boot env HOOKSPLIT_SECRET_KEY={raw_secrets[0]} "
        f"HOOKSPLIT_ADMIN_TOKEN={raw_secrets[1]} "
        f"Cookie hooksplit_session={raw_secrets[2]} "
        f"hash={raw_secrets[3]} "
        f"Authorization: Bearer {raw_secrets[4]} "
        f"stripe={raw_secrets[5]} github={raw_secrets[6]}"
    )

    # 1. JSON log mode
    json_buf = io.StringIO()
    j_log = configure_logging("json", stream=json_buf)
    try:
        raise RuntimeError(f"Crash with whsec_stripe_secret_key_998877 and {raw_secrets[1]}")
    except RuntimeError:
        j_log.error(
            msg,
            exc_info=True,
            extra={
                "fields": {
                    "signing_secret": raw_secrets[7],
                    "nested": {"token": raw_secrets[8], "safe_count": 42},
                }
            },
        )

    json_line = json_buf.getvalue().strip()
    for sec in raw_secrets:
        assert sec not in json_line, f"Leaked secret {sec!r} in JSON log output"

    parsed = json.loads(json_line)
    assert parsed["level"] == "ERROR"
    assert parsed["fields"]["signing_secret"] == "[REDACTED_SECRET]"
    assert parsed["fields"]["nested"]["token"] == "[REDACTED_SECRET]"
    assert parsed["fields"]["nested"]["safe_count"] == 42
    assert "[REDACTED_SECRET]" in parsed["exc"]

    # 2. Console log mode
    con_buf = io.StringIO()
    c_log = configure_logging("console", stream=con_buf)
    c_log.info(
        msg,
        extra={"fields": {"signing_secret": raw_secrets[7]}},
    )
    con_out = con_buf.getvalue()
    for sec in raw_secrets:
        assert sec not in con_out, f"Leaked secret {sec!r} in console log output"
