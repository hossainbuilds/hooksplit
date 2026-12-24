import io
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import pytest

from hooksplit.cli.main import main
from hooksplit.crypto import SecretBox, generate_secret_key
from hooksplit.storage import (
    EndpointCreateInput,
    EndpointRepository,
    EventCreateInput,
    EventRepository,
    SQLiteEngine,
)


def test_list_filters_received_time_inclusively(
    sqlite_engine: SQLiteEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = generate_secret_key()
    monkeypatch.setenv("HOOKSPLIT_SECRET_KEY", key)
    endpoint = EndpointRepository(sqlite_engine, SecretBox(key)).create(
        EndpointCreateInput(
            slug="demo", name="Demo", provider="generic", target_url="https://example.com/events"
        )
    )
    events = EventRepository(sqlite_engine)
    event = EventCreateInput(
        endpoint_id=endpoint.id,
        provider="generic",
        http_method="POST",
        query_string="",
        headers=(),
        raw_body=b"{}",
        signature_valid=-1,
        status="queued",
    )
    ids = [events.create(event, now_ms=ms).id for ms in (999, 1000, 2000, 2001)]
    args = ["events", "list", "--db", str(sqlite_engine.db_path)]
    out = io.StringIO()
    bounds = ["--since", "1970-01-01T00:00:01Z", "--until", "1970-01-01T00:00:02Z"]
    assert main(args + bounds, stdout=out) == 0
    assert [line.split("\t")[0] for line in out.getvalue().splitlines()] == [ids[2], ids[1]]


def test_list_passes_time_bounds_to_server(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOOKSPLIT_TOKEN", "test-only")
    args = ["events", "list", "--server", "https://example.com", "--status", "queued"]
    with patch("hooksplit.cli.main._remote_request", return_value={"events": []}) as request:
        assert main([*args, "--since", "1970-01-01T00:00:00Z"]) == 0
        params = parse_qs(urlsplit(request.call_args.args[2]).query)
        assert params == {"limit": ["25"], "status": ["queued"], "since_ms": ["0"]}
        assert main([*args, "--since", "7d", "--until", "1h"]) == 0
        params = parse_qs(urlsplit(request.call_args.args[2]).query)
        assert int(params["until_ms"][0]) - int(params["since_ms"][0]) == 167 * 3_600_000


def test_invalid_range_does_not_open_database(tmp_path: Path) -> None:
    db = tmp_path / "unused.db"
    err = io.StringIO()
    args = ["events", "list", "--db", str(db), "--since", "1h", "--until", "7d"]
    assert main(args, stderr=err) == 2
    assert "--since" in err.getvalue() and "--until" in err.getvalue()
    assert not db.exists()
