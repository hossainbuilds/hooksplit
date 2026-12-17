"""Integration tests for SQLiteEngine: WAL, STRICT tables, migrations, concurrency & backups."""

from __future__ import annotations

import asyncio
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from hooksplit.exceptions import MigrationError, StorageError
from hooksplit.storage import SQLiteEngine


def test_wal_mode_strict_tables_and_readonly_pool(tmp_path: Path) -> None:
    db_file = tmp_path / "wal_check.db"
    with SQLiteEngine(db_file, synchronous="FULL", read_pool_size=2) as engine:
        applied = engine.migrate()
        assert applied == [1]
        # Second migrate is idempotent
        assert engine.migrate() == []

        mode = engine.run_read(lambda c: c.execute("PRAGMA journal_mode;").fetchone()[0])
        assert str(mode).lower() == "wal"
        assert engine.integrity_check() is True

        # Pooled readers enforce PRAGMA query_only = ON
        with pytest.raises(StorageError, match="readonly"):
            engine.run_read(
                lambda c: c.execute(
                    "INSERT INTO audit_logs (actor, action, target_type, target_id, created_at_ms) "
                    "VALUES ('a','b','c','d',1);"
                )
            )

        # STRICT table rejects wrong type affinity (string into INTEGER column)
        with pytest.raises(StorageError):
            engine.run_write_tx(
                lambda c: c.execute(
                    "INSERT INTO audit_logs (actor, action, target_type, target_id, created_at_ms) "
                    "VALUES ('a','b','c','d','not-an-integer');"
                )
            )

    # Verify Windows file handles are completely released after close()
    db_file.unlink()


def test_migration_upgrade_creates_pre_migration_backup_and_rolls_back_on_error(
    tmp_path: Path,
) -> None:
    mig_dir = tmp_path / "migs"
    mig_dir.mkdir()
    (mig_dir / "0001_init.sql").write_text(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL) STRICT;",
        encoding="utf-8",
    )

    db_file = tmp_path / "upgrade.db"
    with SQLiteEngine(db_file, synchronous="NORMAL") as engine:
        assert engine.migrate(mig_dir) == [1]
        engine.run_write_tx(
            lambda c: c.execute("INSERT INTO items (id, label) VALUES (1, 'seed');")
        )

        # Add a broken 0002 migration
        bad_mig = mig_dir / "0002_broken.sql"
        bad_mig.write_text(
            "ALTER TABLE items ADD COLUMN count INTEGER NOT NULL DEFAULT 0;\n"
            "SELECT * FROM nonexistent_table_syntax_failure;",
            encoding="utf-8",
        )
        with pytest.raises(MigrationError, match="0002_broken"):
            engine.migrate(mig_dir)

        # Pre-upgrade .bak snapshot must exist and pass integrity check
        backups = list(tmp_path.glob("upgrade.db.pre_v0002_*.bak"))
        assert len(backups) == 1
        with sqlite3.connect(str(backups[0])) as bak_conn:
            assert bak_conn.execute("SELECT label FROM items WHERE id = 1;").fetchone()[0] == "seed"

        # Broken migration rolled back cleanly: schema_migrations still at v1, no 'count' column
        cols = [
            r[1]
            for r in engine.run_read(lambda c: c.execute("PRAGMA table_info(items);").fetchall())
        ]
        assert "count" not in cols

        # Fix migration 0002 and apply cleanly
        bad_mig.write_text(
            "ALTER TABLE items ADD COLUMN count INTEGER NOT NULL DEFAULT 7;",
            encoding="utf-8",
        )
        assert engine.migrate(mig_dir) == [2]
        val = engine.run_read(
            lambda c: c.execute("SELECT count FROM items WHERE id = 1;").fetchone()[0]
        )
        assert val == 7


def test_concurrent_readers_and_single_writer_Plus_online_backup(tmp_path: Path) -> None:
    db_file = tmp_path / "concurrent.db"
    backup_file = tmp_path / "backups" / "snapshot.db"

    with SQLiteEngine(db_file, synchronous="NORMAL", read_pool_size=4) as engine:
        engine.migrate()

        def _writer_task(idx: int) -> None:
            engine.run_write_tx(
                lambda c: c.execute(
                    "INSERT INTO audit_logs (actor, action, target_type, target_id, created_at_ms) "
                    "VALUES (?, 'write', 'test', ?, ?);",
                    (f"worker-{idx % 4}", f"id-{idx}", 1_700_000_000_000 + idx),
                )
            )

        def _reader_task(_idx: int) -> int:
            row = engine.run_read(
                lambda c: c.execute("SELECT COUNT(*) FROM audit_logs;").fetchone()
            )
            return int(row[0]) if row else 0

        with ThreadPoolExecutor(max_workers=8) as pool:
            write_futures = [pool.submit(_writer_task, i) for i in range(60)]
            read_futures = [pool.submit(_reader_task, i) for i in range(60)]
            bak_future = pool.submit(engine.backup, backup_file)

            for wf in write_futures:
                wf.result()
            for rf in read_futures:
                assert rf.result() >= 0
            resolved_bak = bak_future.result()

        assert resolved_bak == backup_file.resolve()
        total = engine.run_read(
            lambda c: c.execute("SELECT COUNT(*) FROM audit_logs;").fetchone()[0]
        )
        assert total == 60

        with sqlite3.connect(str(backup_file)) as bconn:
            assert bconn.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"


async def test_async_write_and_read_interfaces(sqlite_engine: SQLiteEngine) -> None:
    async def _insert(idx: int) -> None:
        await sqlite_engine.write_tx(
            lambda c: c.execute(
                "INSERT INTO audit_logs (actor, action, target_type, target_id, created_at_ms) "
                "VALUES ('async', 'ping', 'sys', ?, ?);",
                (f"t-{idx}", 1000 + idx),
            )
        )

    await asyncio.gather(*(_insert(i) for i in range(15)))
    count = await sqlite_engine.read(
        lambda c: int(c.execute("SELECT COUNT(*) FROM audit_logs;").fetchone()[0])
    )
    assert count == 15
