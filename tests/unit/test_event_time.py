from datetime import UTC, datetime

import pytest

from hooksplit.cli.main import _parse_event_time
from hooksplit.exceptions import HookSplitError

NOW = datetime(1970, 1, 8, 0, 0, 0, 123000, tzinfo=UTC)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("1970-01-01T00:00:00Z", 0),
        ("1970-01-01T00:00:01.001+00:00", 1001),
        ("1h", 601_200_123),
        ("24h", 518_400_123),
        ("7d", 123),
        ("30m", 603_000_123),
        ("5s", 604_795_123),
    ],
)
def test_event_time_ms(value: str, expected: int) -> None:
    assert _parse_event_time(value, now=NOW) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "1",
        "-1h",
        "1.5d",
        "2x",
        "9999999999d",
        "2026-02-30T00:00:00Z",
        "2026-12-01T00:00:00",
        "2026-12-01T00:00:00+01:00",
    ],
)
def test_invalid_event_time(value: str) -> None:
    with pytest.raises(HookSplitError, match="UTC"):
        _parse_event_time(value, now=NOW)
