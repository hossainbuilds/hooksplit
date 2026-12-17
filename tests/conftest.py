"""Shared pytest fixtures for HookSplit tests."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from hooksplit.crypto import SecretBox, generate_secret_key
from hooksplit.storage import SQLiteEngine


@pytest.fixture()
def secret_box() -> SecretBox:
    return SecretBox(generate_secret_key())


@pytest.fixture()
def sqlite_engine(tmp_path: Path) -> Iterator[SQLiteEngine]:
    db_file = tmp_path / "test_hooksplit.db"
    engine = SQLiteEngine(db_file, synchronous="NORMAL", read_pool_size=4)
    engine.migrate()
    try:
        yield engine
    finally:
        engine.close()
