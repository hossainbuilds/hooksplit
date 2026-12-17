"""Single-writer + read-only pool SQLite WAL engine, migrations, and online backups (INV-08)."""

from __future__ import annotations

import asyncio
import queue
import re
import sqlite3
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import TypeVar

from hooksplit.config import SqliteSynchronousMode
from hooksplit.exceptions import MigrationError, StorageError

T = TypeVar("T")

_MIGRATION_FILE_RE = re.compile(r"^(\d{4})_([a-z0-9_]+)\.sql$")
_DEFAULT_MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


class SQLiteEngine:
    """Thread-safe and asyncio-safe SQLite WAL engine with a serialized single writer."""

    def __init__(
        self,
        db_path: Path,
        *,
        synchronous: SqliteSynchronousMode = "FULL",
        read_pool_size: int = 4,
        busy_timeout_ms: int = 5000,
    ) -> None:
        if read_pool_size < 1 or read_pool_size > 32:
            raise ValueError("read_pool_size must be between 1 and 32")
        self._db_path = db_path.resolve()
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._synchronous = synchronous
        self._read_pool_size = read_pool_size
        self._busy_timeout_ms = busy_timeout_ms
        self._closed = False

        self._writer_executor = ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="hooksplit-sqlite-writer",
        )
        self._reader_executor = ThreadPoolExecutor(
            max_workers=read_pool_size,
            thread_name_prefix="hooksplit-sqlite-reader",
        )
        self._writer_conn: sqlite3.Connection | None = None
        self._read_pool: queue.LifoQueue[sqlite3.Connection] = queue.LifoQueue(
            maxsize=read_pool_size
        )

        # Open and initialize the writer connection inside the dedicated writer thread.
        self._writer_executor.submit(self._init_writer_connection).result()
        self._init_read_pool()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def _init_writer_connection(self) -> None:
        is_new_file = not self._db_path.exists() or self._db_path.stat().st_size == 0
        conn = sqlite3.connect(
            str(self._db_path),
            isolation_level=None,  # Explicit BEGIN IMMEDIATE / COMMIT transaction control
            check_same_thread=True,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute(f"PRAGMA busy_timeout = {self._busy_timeout_ms};")
            conn.execute("PRAGMA foreign_keys = ON;")
            if is_new_file:
                conn.execute("PRAGMA auto_vacuum = INCREMENTAL;")
            mode_row = conn.execute("PRAGMA journal_mode = WAL;").fetchone()
            if mode_row is None or str(mode_row[0]).lower() != "wal":
                raise StorageError(f"Failed to enable SQLite WAL journal_mode on {self._db_path}")
            conn.execute(f"PRAGMA synchronous = {self._synchronous};")
            conn.execute("PRAGMA wal_autocheckpoint = 1000;")
            conn.execute("PRAGMA temp_store = MEMORY;")
        except Exception:
            conn.close()
            raise
        self._writer_conn = conn

    def _open_readonly_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self._db_path),
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute(f"PRAGMA busy_timeout = {self._busy_timeout_ms};")
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA temp_store = MEMORY;")
            conn.execute("PRAGMA query_only = ON;")
        except Exception:
            conn.close()
            raise
        return conn

    def _init_read_pool(self) -> None:
        for _ in range(self._read_pool_size):
            self._read_pool.put(self._open_readonly_connection())

    @contextmanager
    def _borrow_reader(self) -> Iterator[sqlite3.Connection]:
        if self._closed:
            raise StorageError("SQLiteEngine is closed")
        conn = self._read_pool.get()
        try:
            yield conn
        finally:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            self._read_pool.put(conn)

    def _execute_write_in_thread(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        if self._closed or self._writer_conn is None:
            raise StorageError("SQLiteEngine is closed")
        conn = self._writer_conn
        try:
            return fn(conn)
        except sqlite3.Error as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise StorageError(f"SQLite write error: {exc}") from exc
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise

    def run_write(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """Execute a callable synchronously on the serialized single-writer thread."""
        if self._closed:
            raise StorageError("SQLiteEngine is closed")
        future = self._writer_executor.submit(self._execute_write_in_thread, fn)
        return future.result()

    def run_write_tx(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """Execute a callable inside an explicit BEGIN IMMEDIATE ... COMMIT transaction."""

        def _wrapped(conn: sqlite3.Connection) -> T:
            conn.execute("BEGIN IMMEDIATE;")
            result = fn(conn)
            conn.execute("COMMIT;")
            return result

        return self.run_write(_wrapped)

    def run_read(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """Execute a read-only query synchronously using a pooled query_only connection."""
        with self._borrow_reader() as conn:
            try:
                return fn(conn)
            except sqlite3.Error as exc:
                raise StorageError(f"SQLite read error: {exc}") from exc

    async def write(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """Execute a callable on the single-writer thread without blocking asyncio."""
        if self._closed:
            raise StorageError("SQLiteEngine is closed")
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            self._writer_executor,
            self._execute_write_in_thread,
            fn,
        )

    async def write_tx(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """Execute an atomic BEGIN IMMEDIATE ... COMMIT write off the asyncio loop."""

        def _wrapped(conn: sqlite3.Connection) -> T:
            conn.execute("BEGIN IMMEDIATE;")
            result = fn(conn)
            conn.execute("COMMIT;")
            return result

        return await self.write(_wrapped)

    async def read(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """Execute a read-only query on the reader thread pool without blocking asyncio."""
        if self._closed:
            raise StorageError("SQLiteEngine is closed")
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self._reader_executor, self.run_read, fn)

    def migrate(self, migrations_dir: Path | None = None) -> list[int]:
        """Apply pending ordered SQL migrations atomically, snapshotting existing DBs first."""
        target_dir = _DEFAULT_MIGRATIONS_DIR if migrations_dir is None else migrations_dir
        if not target_dir.is_dir():
            raise MigrationError(f"Migrations directory does not exist: {target_dir}")

        discovered: list[tuple[int, str, Path]] = []
        seen_versions: set[int] = set()
        for sql_file in sorted(target_dir.glob("*.sql")):
            match = _MIGRATION_FILE_RE.match(sql_file.name)
            if not match:
                raise MigrationError(
                    f"Invalid migration filename {sql_file.name!r}; expected NNNN_description.sql"
                )
            version = int(match.group(1))
            if version in seen_versions:
                raise MigrationError(f"Duplicate migration version {version:04d}")
            seen_versions.add(version)
            discovered.append((version, match.group(2), sql_file))

        def _run_migrations(conn: sqlite3.Connection) -> list[int]:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at_ms INTEGER NOT NULL
                ) STRICT;
                """
            )
            rows = conn.execute(
                "SELECT version FROM schema_migrations ORDER BY version ASC;"
            ).fetchall()
            applied_set = {int(r["version"]) for r in rows}
            pending = [item for item in discovered if item[0] not in applied_set]
            if not pending:
                return []

            # Automatic pre-upgrade snapshot whenever upgrading an already-populated schema.
            if applied_set:
                next_ver = pending[0][0]
                ts = int(time.time() * 1000)
                bak_path = self._db_path.with_name(
                    f"{self._db_path.name}.pre_v{next_ver:04d}_{ts}.bak"
                )
                self._perform_online_backup_on_conn(conn, bak_path)

            newly_applied: list[int] = []
            for version, name, sql_file in pending:
                sql_text = sql_file.read_text(encoding="utf-8")
                statements = _split_sql_statements(sql_text)
                conn.execute("BEGIN EXCLUSIVE;")
                try:
                    for stmt in statements:
                        conn.execute(stmt)
                    conn.execute(
                        "INSERT INTO schema_migrations (version, name, applied_at_ms) "
                        "VALUES (?, ?, ?);",
                        (version, name, int(time.time() * 1000)),
                    )
                    conn.execute("COMMIT;")
                except sqlite3.Error as exc:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise MigrationError(
                        f"Failed applying migration {version:04d}_{name}: {exc}"
                    ) from exc
                newly_applied.append(version)
            return newly_applied

        return self.run_write(_run_migrations)

    @staticmethod
    def _perform_online_backup_on_conn(source_conn: sqlite3.Connection, dest_path: Path) -> Path:
        dest_resolved = dest_path.resolve()
        dest_resolved.parent.mkdir(parents=True, exist_ok=True)
        dest_conn = sqlite3.connect(str(dest_resolved))
        try:
            source_conn.backup(dest_conn, pages=250, sleep=0.01)
            check_row = dest_conn.execute("PRAGMA integrity_check;").fetchone()
            if check_row is None or str(check_row[0]).lower() != "ok":
                raise StorageError(
                    f"Backup integrity_check failed for {dest_resolved}: {check_row}"
                )
        finally:
            dest_conn.close()
        return dest_resolved

    def backup(self, dest_path: Path) -> Path:
        """Create a consistent online backup of the live WAL database and verify integrity."""
        if dest_path.resolve() == self._db_path:
            raise StorageError("Backup destination cannot be the active database path")
        return self.run_write(lambda conn: self._perform_online_backup_on_conn(conn, dest_path))

    def integrity_check(self) -> bool:
        """Run PRAGMA integrity_check on a read connection."""

        def _check(conn: sqlite3.Connection) -> bool:
            row = conn.execute("PRAGMA integrity_check;").fetchone()
            return row is not None and str(row[0]).lower() == "ok"

        return self.run_read(_check)

    def close(self) -> None:
        """Release all reader and writer SQLite handles deterministically."""
        if self._closed:
            return
        self._closed = True
        while True:
            try:
                reader_conn = self._read_pool.get_nowait()
            except queue.Empty:
                break
            reader_conn.close()

        def _close_writer() -> None:
            if self._writer_conn is not None:
                with suppress(sqlite3.Error):
                    self._writer_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                self._writer_conn.close()
                self._writer_conn = None

        self._writer_executor.submit(_close_writer).result()
        self._writer_executor.shutdown(wait=True)
        self._reader_executor.shutdown(wait=True)

    def __enter__(self) -> SQLiteEngine:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


def _split_sql_statements(sql_script: str) -> list[str]:
    """Split a DDL SQL script into complete statements using sqlite3.complete_statement."""
    statements: list[str] = []
    buffer: list[str] = []
    for raw_line in sql_script.splitlines():
        stripped = raw_line.strip()
        if not buffer and (not stripped or stripped.startswith("--")):
            continue
        buffer.append(raw_line)
        candidate = "\n".join(buffer)
        if sqlite3.complete_statement(candidate):
            clean = candidate.strip()
            if clean:
                statements.append(clean)
            buffer.clear()
    if buffer:
        leftover = "\n".join(buffer).strip()
        if leftover and not all(
            line.strip().startswith("--") or not line.strip() for line in buffer
        ):
            raise MigrationError(f"Incomplete SQL statement at end of migration: {leftover[:120]}")
    return statements
