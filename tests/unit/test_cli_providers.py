"""Offline discovery of webhook providers through the CLI."""

from __future__ import annotations

import json
from io import StringIO

import pytest

from hooksplit.cli.main import main
from hooksplit.providers import AVAILABLE_FIXTURES, supported_provider_names


def test_providers_list_table() -> None:
    out = StringIO()
    assert main(["providers", "list"], stdout=out) == 0
    heading, *lines = out.getvalue().splitlines()
    assert "Signed fixtures" in heading
    assert [line.split()[0] for line in lines] == list(supported_provider_names())
    assert "Stripe-Signature" in out.getvalue()


def test_providers_list_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(AVAILABLE_FIXTURES, "stripe")
    out = StringIO()
    assert main(["providers", "list", "--json"], stdout=out) == 0
    rows = {row["provider"]: row for row in json.loads(out.getvalue())}
    assert set(rows) == set(supported_provider_names())
    for name, row in rows.items():
        assert row["signature_headers"]
        assert row["signed_fixtures"] is (name in AVAILABLE_FIXTURES)
    assert rows["slack"]["signature_headers"] == ["X-Slack-Signature", "X-Slack-Request-Timestamp"]
    assert "X-Webhook-Signature" in rows["generic"]["signature_headers"]


def test_providers_requires_subcommand() -> None:
    with pytest.raises(SystemExit) as exc:
        main(["providers"])
    assert exc.value.code == 2
