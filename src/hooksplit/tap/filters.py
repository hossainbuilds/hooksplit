"""Header and JSON dot-path filter matching for live WebSocket tap subscriptions."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from hooksplit.exceptions import ConfigError

_MAX_FILTER_COUNT = 32
_MAX_PATH_DEPTH = 24
_MAX_FILTER_STR_LEN = 512


def _validate_path_segments(raw_path: str) -> tuple[str, ...]:
    cleaned = raw_path.strip()
    if not cleaned or len(cleaned) > _MAX_FILTER_STR_LEN:
        raise ConfigError(f"Invalid JSON filter path: {raw_path!r}")
    segments = tuple(part.strip() for part in cleaned.split("."))
    if any(not seg for seg in segments):
        raise ConfigError(f"JSON filter path cannot contain empty segments: {raw_path!r}")
    if len(segments) > _MAX_PATH_DEPTH:
        raise ConfigError(
            f"JSON filter path exceeds maximum depth of {_MAX_PATH_DEPTH}: {raw_path!r}"
        )
    return segments


def extract_json_dot_path(doc: Any, segments: Sequence[str]) -> tuple[bool, Any]:
    """Traverse nested JSON dicts and lists using dot-path segments (e.g. entry.0.id)."""
    cur: Any = doc
    for seg in segments:
        if isinstance(cur, dict):
            if seg not in cur:
                return False, None
            cur = cur[seg]
        elif isinstance(cur, list):
            if not seg.isdigit():
                return False, None
            idx = int(seg)
            if idx < 0 or idx >= len(cur):
                return False, None
            cur = cur[idx]
        else:
            return False, None
    return True, cur


def _scalar_matches_expected(actual: Any, expected: str) -> bool:
    if isinstance(actual, str):
        return actual == expected
    if isinstance(actual, bool):
        return ("true" if actual else "false") == expected.lower()
    if isinstance(actual, (int, float)):
        return str(actual) == expected
    if actual is None:
        return expected.lower() == "null"
    return False


@dataclass(frozen=True, slots=True)
class TapFilterSpec:
    """Immutable subscription filter applied by TapHub prior to WebSocket enqueue."""

    endpoint_slugs: frozenset[str] = frozenset()
    header_filters: tuple[tuple[str, str], ...] = ()
    json_path_equals: tuple[tuple[tuple[str, ...], str], ...] = ()

    @classmethod
    def from_wire(
        cls,
        *,
        endpoints: Sequence[str] | None = None,
        header_filters: Mapping[str, str] | None = None,
        json_path_equals: Mapping[str, str] | None = None,
    ) -> TapFilterSpec:
        slugs: set[str] = set()
        if endpoints:
            if len(endpoints) > _MAX_FILTER_COUNT:
                raise ConfigError(f"Too many endpoint filters (max {_MAX_FILTER_COUNT})")
            for raw_slug in endpoints:
                if not isinstance(raw_slug, str):
                    raise ConfigError("Endpoint filter entries must be strings")
                norm = raw_slug.strip().lower()
                if norm and norm != "*":
                    slugs.add(norm)

        hdr_pairs: list[tuple[str, str]] = []
        if header_filters:
            if len(header_filters) > _MAX_FILTER_COUNT:
                raise ConfigError(f"Too many header filters (max {_MAX_FILTER_COUNT})")
            for raw_k, raw_v in header_filters.items():
                if not isinstance(raw_k, str) or not isinstance(raw_v, str):
                    raise ConfigError("Header filter keys and values must be strings")
                k = raw_k.strip().lower()
                if not k or len(k) > 128 or len(raw_v) > _MAX_FILTER_STR_LEN:
                    raise ConfigError(f"Invalid header filter {raw_k!r}")
                hdr_pairs.append((k, raw_v))

        path_pairs: list[tuple[tuple[str, ...], str]] = []
        if json_path_equals:
            if len(json_path_equals) > _MAX_FILTER_COUNT:
                raise ConfigError(f"Too many JSON path filters (max {_MAX_FILTER_COUNT})")
            for raw_path, raw_expected in json_path_equals.items():
                if not isinstance(raw_path, str) or not isinstance(raw_expected, str):
                    raise ConfigError("JSON path filter keys and values must be strings")
                if len(raw_expected) > _MAX_FILTER_STR_LEN:
                    raise ConfigError(f"Filter value too long for path {raw_path!r}")
                segs = _validate_path_segments(raw_path)
                path_pairs.append((segs, raw_expected))

        return cls(
            endpoint_slugs=frozenset(slugs),
            header_filters=tuple(hdr_pairs),
            json_path_equals=tuple(path_pairs),
        )

    def to_wire_summary(self) -> dict[str, Any]:
        return {
            "endpoints": sorted(self.endpoint_slugs),
            "header_filters": dict(self.header_filters),
            "json_path_equals": {".".join(segs): val for segs, val in self.json_path_equals},
        }

    def matches(
        self,
        *,
        endpoint_slug: str,
        headers: Sequence[tuple[str, str]],
        raw_body: bytes,
    ) -> bool:
        """Return True when an inbound event satisfies endpoint, header, and JSON predicates."""
        if self.endpoint_slugs and endpoint_slug.lower() not in self.endpoint_slugs:
            return False

        if self.header_filters:
            by_name: dict[str, list[str]] = {}
            for h_key, h_val in headers:
                by_name.setdefault(h_key.strip().lower(), []).append(h_val.strip())
            for req_name, req_val in self.header_filters:
                candidates = by_name.get(req_name)
                if not candidates or req_val not in candidates:
                    return False

        if self.json_path_equals:
            if not raw_body:
                return False
            try:
                parsed = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return False
            for segs, expected in self.json_path_equals:
                found, actual = extract_json_dot_path(parsed, segs)
                if not found or not _scalar_matches_expected(actual, expected):
                    return False

        return True


def parse_cli_where_filters(
    where_exprs: Sequence[str],
    header_exprs: Sequence[str] = (),
) -> tuple[dict[str, str], dict[str, str]]:
    """Parse CLI '--where path=val' (or 'header:Name=val') and '--header Name=val' arguments."""
    header_filters: dict[str, str] = {}
    json_filters: dict[str, str] = {}

    for expr in header_exprs:
        key, sep, val = expr.partition("=")
        if not sep or not key.strip():
            raise ConfigError(f"Invalid header filter {expr!r}; expected 'Header-Name=value'")
        header_filters[key.strip().lower()] = val

    for expr in where_exprs:
        lhs, sep, rhs = expr.partition("=")
        if not sep or not lhs.strip():
            raise ConfigError(f"Invalid --where expression {expr!r}; expected 'json.path=value'")
        cleaned_lhs = lhs.strip()
        if cleaned_lhs.lower().startswith("header:"):
            hdr_name = cleaned_lhs[7:].strip().lower()
            if not hdr_name:
                raise ConfigError(f"Invalid header filter expression {expr!r}")
            header_filters[hdr_name] = rhs
        else:
            _validate_path_segments(cleaned_lhs)
            json_filters[cleaned_lhs] = rhs

    return header_filters, json_filters
