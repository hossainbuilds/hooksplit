"""FTS5 query escaping and payload/header redaction utilities (INV-09, T-13, T-16)."""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Iterable, Sequence
from typing import Any

DEFAULT_REDACTED_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "proxy-authorization",
        "x-api-key",
        "x-telegram-bot-api-secret-token",
    }
)

_TOKEN_SPLIT_RE = re.compile(r"\s+")
_MAX_FTS_TOKENS = 16
_MAX_FTS_QUERY_LEN = 256
_MAX_INDEXED_PAYLOAD_CHARS = 65_536


def sanitize_fts5_query(raw_query: str) -> str:
    """Convert arbitrary user search text into safe quoted FTS5 phrase terms (T-13).

    Every non-empty whitespace token is wrapped in double quotes with internal quotes
    doubled, preventing FTS5 operator syntax (NEAR, OR, NOT, column:, *, ^) from raising
    sqlite3.OperationalError or probing unintended virtual columns.
    """
    cleaned = raw_query.replace("\x00", " ").strip()[:_MAX_FTS_QUERY_LEN]
    if not cleaned:
        return ""
    tokens: list[str] = []
    for part in _TOKEN_SPLIT_RE.split(cleaned):
        stripped = part.strip()
        if not stripped:
            continue
        # Strip punctuation-only tokens that match zero FTS5 unicode61 terms
        if not any(ch.isalnum() for ch in stripped):
            continue
        escaped = stripped.replace('"', '""')
        tokens.append(f'"{escaped}"')
        if len(tokens) >= _MAX_FTS_TOKENS:
            break
    return " ".join(tokens)


def redact_headers(
    headers: Sequence[tuple[str, str]],
    extra_redacted_names: Iterable[str] = (),
) -> tuple[tuple[str, str], ...]:
    """Return header pairs with sensitive values replaced by '[REDACTED]' (INV-09)."""
    deny_set = set(DEFAULT_REDACTED_HEADERS)
    for name in extra_redacted_names:
        normalized = name.strip().lower()
        if normalized:
            deny_set.add(normalized)
    result: list[tuple[str, str]] = []
    for key, value in headers:
        if key.strip().lower() in deny_set:
            result.append((key, "[REDACTED]"))
        else:
            result.append((key, value))
    return tuple(result)


def _scrub_path(node: Any, parts: list[str]) -> None:
    if not parts:
        return
    head = parts[0]
    rest = parts[1:]
    if isinstance(node, dict):
        if head in node:
            if not rest:
                node[head] = "[REDACTED]"
            else:
                _scrub_path(node[head], rest)
    elif isinstance(node, list):
        if head == "*":
            for idx, item in enumerate(node):
                if not rest:
                    node[idx] = "[REDACTED]"
                else:
                    _scrub_path(item, rest)
        elif head.isdigit():
            index = int(head)
            if 0 <= index < len(node):
                if not rest:
                    node[index] = "[REDACTED]"
                else:
                    _scrub_path(node[index], rest)


def redact_payload_for_text_view(
    raw_body: bytes,
    redact_json_paths: Sequence[str] = (),
    *,
    max_chars: int = _MAX_INDEXED_PAYLOAD_CHARS,
) -> str | None:
    """Decode UTF-8 text payload and scrub configured JSON paths; return None for binary blobs."""
    if not raw_body:
        return ""
    if b"\x00" in raw_body:
        return None
    try:
        decoded = raw_body.decode("utf-8")
    except UnicodeDecodeError:
        return None

    if redact_json_paths:
        try:
            parsed = json.loads(decoded)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, (dict, list)):
            cloned = copy.deepcopy(parsed)
            for dot_path in redact_json_paths:
                segments = [seg for seg in dot_path.strip().split(".") if seg]
                if segments:
                    _scrub_path(cloned, segments)
            decoded = json.dumps(cloned, ensure_ascii=False, separators=(",", ":"))

    return decoded[:max_chars]
