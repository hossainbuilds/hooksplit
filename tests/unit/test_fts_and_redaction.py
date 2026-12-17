"""Unit and security tests for FTS5 query escaping (T-13) and header/JSON redaction (INV-09)."""

from __future__ import annotations

import json

import pytest

from hooksplit.storage import (
    redact_headers,
    redact_payload_for_text_view,
    sanitize_fts5_query,
)


@pytest.mark.parametrize(
    "malicious_input",
    [
        'invoice.paid" OR 1=1 --',
        "NEAR(secret, token, 5)",
        "payload_text:whsec_*",
        '"""unbalanced"quote*',
        "NOT * ^ - + () :",
        "order_123\x00DROP TABLE events;",
    ],
)
def test_sanitize_fts5_query_neutralizes_operators(malicious_input: str) -> None:
    sanitized = sanitize_fts5_query(malicious_input)
    # Every emitted token must be enclosed in double quotes
    if sanitized:
        for part in sanitized.split(" "):
            assert part.startswith('"') and part.endswith('"')
    assert "\x00" not in sanitized


def test_sanitize_fts5_query_empty_and_punctuation_only() -> None:
    assert sanitize_fts5_query("   ") == ""
    assert sanitize_fts5_query("*** --- ::: ()") == ""
    assert sanitize_fts5_query("cus_99A invoice_paid") == '"cus_99A" "invoice_paid"'


def test_redact_headers_scrubs_defaults_and_custom_case_insensitively() -> None:
    raw = [
        ("Content-Type", "application/json"),
        ("Authorization", "Bearer secret_jwt"),
        ("cookie", "session=xyz"),
        ("X-Telegram-Bot-Api-Secret-Token", "tg_sec_123"),
        ("X-Custom-Secret", "top_secret"),
        ("X-Stripe-Signature", "t=123,v1=abc"),
    ]
    scrubbed = dict(redact_headers(raw, extra_redacted_names=["X-Custom-Secret"]))
    assert scrubbed["Content-Type"] == "application/json"
    assert scrubbed["X-Stripe-Signature"] == "t=123,v1=abc"
    assert scrubbed["Authorization"] == "[REDACTED]"
    assert scrubbed["cookie"] == "[REDACTED]"
    assert scrubbed["X-Telegram-Bot-Api-Secret-Token"] == "[REDACTED]"
    assert scrubbed["X-Custom-Secret"] == "[REDACTED]"


def test_redact_payload_for_text_view_handles_nested_json_and_binary() -> None:
    body = json.dumps(
        {
            "event": "order.created",
            "customer": {"email": "buyer@example.com", "card_token": "tok_secret_99"},
            "items": [
                {"sku": "A1", "pin": "1111"},
                {"sku": "B2", "pin": "2222"},
            ],
        }
    ).encode("utf-8")

    redacted = redact_payload_for_text_view(
        body,
        redact_json_paths=["customer.card_token", "items.*.pin"],
    )
    assert redacted is not None
    assert "tok_secret_99" not in redacted
    assert "1111" not in redacted
    assert "2222" not in redacted
    assert "buyer@example.com" in redacted
    assert "[REDACTED]" in redacted

    # Binary payloads with NUL or invalid UTF-8 return None safely
    assert redact_payload_for_text_view(b"\x89PNG\r\n\x1a\n\x00\x00\x00") is None
    assert redact_payload_for_text_view(b"\xff\xfe\xfd") is None
