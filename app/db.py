"""Database connections.

Two databases, two trust levels:

* ``open_source_ro`` – the connection the agent and the detection engine use. It is opened with the
  SQLite URI ``file:...?mode=ro`` *and* ``PRAGMA query_only=ON``, so any write raises
  ``sqlite3.OperationalError: attempt to write a readonly database``. This is enforced by SQLite,
  not by convention.
* ``open_source_rw`` – may only be used by ``app/executor.py`` (and by the seeder that builds the
  mock systems of record). ``tests/test_readonly.py`` asserts no other module references it.
* ``open_app`` – AccessGuard's own state (runs, findings, proposals, audit log, ...).
"""
from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from app.config import Settings, get_settings
from app.models import APP_DDL

# Serialises the background worker against "reset demo data" so files are never swapped mid-step.
STATE_LOCK = threading.RLock()


def utcnow() -> str:
    """Current UTC time as an ISO-8601 string with seconds precision."""
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _configure(conn: sqlite3.Connection) -> sqlite3.Connection:
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 10000")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def open_source_ro(settings: Settings | None = None) -> sqlite3.Connection:
    """Open the systems-of-record database read-only (the only source connection the agent gets)."""
    s = settings or get_settings()
    uri = f"file:{Path(s.source_db_path).resolve()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, check_same_thread=False, isolation_level=None)
    _configure(conn)
    conn.execute("PRAGMA query_only = ON")
    return conn


def open_source_rw(settings: Settings | None = None) -> sqlite3.Connection:
    """Open the systems-of-record database read-write. Executor and seeder only."""
    s = settings or get_settings()
    Path(s.data_dir).mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(s.source_db_path), check_same_thread=False, isolation_level=None)
    return _configure(conn)


def open_app(settings: Settings | None = None) -> sqlite3.Connection:
    """Open AccessGuard's own state database in autocommit mode (use ``tx`` for transactions)."""
    s = settings or get_settings()
    Path(s.data_dir).mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(s.app_db_path), check_same_thread=False, isolation_level=None)
    _configure(conn)
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def app_db(settings: Settings | None = None) -> Iterator[sqlite3.Connection]:
    """Context manager yielding an app-db connection that is closed afterwards."""
    conn = open_app(settings)
    try:
        yield conn
    finally:
        conn.close()


@contextmanager
def tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Run a block in a ``BEGIN IMMEDIATE`` write transaction (commit on success, roll back on error).

    Nested use is allowed: if a transaction is already open the block simply joins it.
    """
    if conn.in_transaction:
        yield conn
        return
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")


def init_app_db(conn: sqlite3.Connection) -> None:
    """Create all app tables, indexes and the audit-log append-only triggers (idempotent)."""
    conn.executescript(APP_DDL)


def get_setting(conn: sqlite3.Connection, key: str, default: str | None = None) -> str | None:
    """Read a value from the ``settings`` table."""
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(conn: sqlite3.Connection, key: str, value: str | None) -> None:
    """Upsert (or delete when ``value`` is None) a value in the ``settings`` table."""
    if value is None:
        conn.execute("DELETE FROM settings WHERE key = ?", (key,))
    else:
        conn.execute(
            "INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )
