import base64
import io
import shlex
import shutil
import subprocess
from unittest.mock import patch

import httpx
import pytest

from hooksplit.cli.main import _format_curl, main
from hooksplit.crypto import SecretBox, generate_secret_key
from hooksplit.storage import (
    EndpointCreateInput,
    EndpointRepository,
    EventCreateInput,
    EventRepository,
    SQLiteEngine,
)


def test_export_local(sqlite_engine: SQLiteEngine, monkeypatch: pytest.MonkeyPatch) -> None:
    key = generate_secret_key()
    monkeypatch.setenv("HOOKSPLIT_SECRET_KEY", key)
    endpoint = EndpointRepository(sqlite_engine, SecretBox(key)).create(
        EndpointCreateInput(
            slug="demo", name="Demo", provider="generic", target_url="https://example.com/events"
        )
    )
    payload = b"@literal's\nnext"
    event = EventRepository(sqlite_engine).create(
        EventCreateInput(
            endpoint_id=endpoint.id,
            provider="generic",
            http_method="PATCH",
            query_string="",
            headers=(
                ("Authorization", "synthetic-token"),
                ("X-Gitlab-Token", "synthetic-gitlab"),
                ("X-Secret", "[REDACTED]"),
                ("Connection", "X-Hop"),
                ("X-Hop", "not-forwarded"),
                ("Content-Length", "1"),
                ("X-Note", "hello's world"),
            ),
            raw_body=payload,
            signature_valid=-1,
            status="queued",
        )
    )
    out = io.StringIO()
    args = ["events", "export", event.id, "--format", "curl", "--db", str(sqlite_engine.db_path)]
    assert main(args, stdout=out) == 0
    tokens = shlex.split(out.getvalue())
    assert tokens[:4] == ["printf", "%s", payload.decode(), "|"]
    assert "PATCH" in tokens
    assert "X-Note: hello's world" in tokens
    assert "@-" in tokens
    assert tokens[-1] == "http://127.0.0.1:8000/webhook"
    for blocked in ("synthetic-token", "synthetic-gitlab", "[REDACTED]", "X-Hop", "Content-Length"):
        assert blocked not in out.getvalue()


def test_export_remote(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOOKSPLIT_TOKEN", "synthetic-token")
    data = {
        "http_method": "PUT",
        "headers": [["X-Api-Key", "synthetic-key"], ["Content-Type", "text/plain"]],
    }
    with (
        patch("hooksplit.cli.main._remote_request", return_value=data) as detail,
        patch(
            "hooksplit.cli.main.httpx.get", return_value=httpx.Response(200, content=b"'hi\n")
        ) as raw,
    ):
        out = io.StringIO()
        assert (
            main(["events", "export", "evt_example", "--server", "https://example.com"], stdout=out)
            == 0
        )
        detail.assert_called_once()
        raw.assert_called_once()
        assert raw.call_args.args[0].endswith("/api/v1/events/evt_example/raw")
        assert "synthetic" not in out.getvalue()
        assert shlex.split(out.getvalue())[:4] == ["printf", "%s", "'hi\n", "|"]


def test_export_binary_round_trip() -> None:
    raw = b"\x00\xff\x80"
    cmd = _format_curl("POST", [], raw, "http://localhost/webhook")
    tokens = shlex.split(cmd)
    assert base64.b64decode(tokens[2]) == raw
    assert tokens[3:7] == ["|", "base64", "-d", "|"]


def test_export_rejects_external_target(tmp_path) -> None:
    db = tmp_path / "unused.db"
    out, err = io.StringIO(), io.StringIO()
    args = ["events", "export", "evt_example", "--db", str(db), "--target", "http://example.com"]
    assert main(args, stdout=out, stderr=err) != 0
    assert not out.getvalue() and not db.exists()


@pytest.mark.parametrize("payload", [b"@literal's\n$(echo not-expanded)", b"\x00\xff"])
def test_export_shell_command_preserves_exact_bytes(payload: bytes) -> None:
    shell = shutil.which("sh")
    if shell is None or (b"\x00" in payload and shutil.which("base64") is None):
        pytest.skip("POSIX shell (and base64 for binary payloads) unavailable")
    command = _format_curl("POST", [], payload, "http://localhost/webhook")
    # Substitute a shell function for curl: exercise the quoting without sending any request.
    result = subprocess.run(
        [shell, "-c", "curl() { cat; }\n" + command],
        check=True,
        capture_output=True,
    )
    assert result.stdout == payload
