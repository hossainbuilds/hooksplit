"""Structured JSON and console logging with automatic secret scrubbing (INV-09, T-16)."""

from __future__ import annotations

import datetime
import json
import logging
import re
import sys
from collections.abc import Mapping
from typing import Any, TextIO

from hooksplit.config import LogFormatMode

_LOG_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?i)\b(HOOKSPLIT_(?:SECRET_KEY|ADMIN_TOKEN|ADMIN_PASSWORD_HASH|TOKEN))\s*=\s*\S+"
        ),
        r"\1=[REDACTED_SECRET]",
    ),
    (
        re.compile(r"(?i)\b(hooksplit_session)\s*=\s*[^;\s\"']+"),
        r"\1=[REDACTED_SECRET]",
    ),
    (
        re.compile(r"\$argon2id\$[^\s\"']+"),
        "[REDACTED_HASH]",
    ),
    (
        re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
        r"\1 [REDACTED_SECRET]",
    ),
    (
        re.compile(r"\bhst_[A-Za-z0-9_-]{20,}\b"),
        "[REDACTED_SECRET]",
    ),
    (
        re.compile(r"\b(?:whsec|sk_live|sk_test|rk_live|rk_test)_[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED_SECRET]",
    ),
    (
        re.compile(r"\b(?:ghp|gho|ghs|github_pat)_[A-Za-z0-9_]{16,}\b"),
        "[REDACTED_SECRET]",
    ),
    (
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        "[REDACTED_SECRET]",
    ),
    (
        re.compile(
            r'(?i)("(?:signing_secret|verify_token|downstream_signing_secret|'
            r'csrf_token|password|credential)"\s*:\s*")([^"]*)"'
        ),
        r'\1[REDACTED_SECRET]"',
    ),
)

_SENSITIVE_FIELD_KEYS: frozenset[str] = frozenset(
    {
        "secret",
        "secret_key",
        "signing_secret",
        "verify_token",
        "downstream_signing_secret",
        "token",
        "admin_token",
        "bearer_token",
        "password",
        "password_hash",
        "credential",
        "authorization",
        "cookie",
        "csrf_token",
    }
)


def scrub_log_text(text: str) -> str:
    """Scrub tokens, signing keys, cookies, and hashes from log strings and tracebacks."""
    if not text:
        return ""
    out = text
    for pattern, repl in _LOG_SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def scrub_log_value(value: Any, *, key_name: str = "") -> Any:
    """Recursively scrub secrets inside structured log mappings and sequences."""
    if key_name.strip().lower() in _SENSITIVE_FIELD_KEYS:
        return "[REDACTED_SECRET]"
    if isinstance(value, str):
        return scrub_log_text(value)
    if isinstance(value, Mapping):
        return {str(k): scrub_log_value(v, key_name=str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub_log_value(item) for item in value]
    return value


class SecretScrubbingJSONFormatter(logging.Formatter):
    """Structured single-line JSON log formatter enforcing INV-09 secret non-disclosure."""

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.datetime.fromtimestamp(record.created, tz=datetime.UTC).isoformat(
            timespec="milliseconds"
        )
        payload: dict[str, Any] = {
            "ts": ts,
            "level": record.levelname,
            "logger": record.name,
            "msg": scrub_log_text(record.getMessage()),
        }
        extra_fields = getattr(record, "fields", None)
        if isinstance(extra_fields, Mapping):
            payload["fields"] = scrub_log_value(extra_fields)

        if record.exc_info:
            raw_exc = self.formatException(record.exc_info)
            payload["exc"] = scrub_log_text(raw_exc)

        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


class SecretScrubbingConsoleFormatter(logging.Formatter):
    """Human-readable console log formatter enforcing INV-09 secret non-disclosure."""

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.datetime.fromtimestamp(record.created, tz=datetime.UTC).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        msg = scrub_log_text(record.getMessage())
        extra_fields = getattr(record, "fields", None)
        suffix = ""
        if isinstance(extra_fields, Mapping) and extra_fields:
            safe_extra = scrub_log_value(extra_fields)
            suffix = " " + json.dumps(safe_extra, separators=(",", ":"), ensure_ascii=False)

        line = f"{ts} [{record.levelname}] {record.name}: {msg}{suffix}"
        if record.exc_info:
            line = f"{line}\n{scrub_log_text(self.formatException(record.exc_info))}"
        return line


def configure_logging(
    log_format: LogFormatMode = "json",
    *,
    stream: TextIO | None = None,
    level: int = logging.INFO,
) -> logging.Logger:
    """Configure the root 'hooksplit' logger with secret-scrubbing formatters."""
    logger = logging.getLogger("hooksplit")
    logger.setLevel(level)
    logger.handlers.clear()
    logger.propagate = False

    handler = logging.StreamHandler(sys.stderr if stream is None else stream)
    handler.setLevel(level)
    formatter: logging.Formatter = (
        SecretScrubbingJSONFormatter()
        if log_format == "json"
        else SecretScrubbingConsoleFormatter()
    )
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    return logger
