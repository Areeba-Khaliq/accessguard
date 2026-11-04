import re
import sqlite3
from pathlib import Path

import pytest

from app.db import open_source_ro

APP_DIR = Path(__file__).resolve().parent.parent / "app"


def test_agent_connection_cannot_write(seeded):
    conn = open_source_ro(seeded)
    with pytest.raises(sqlite3.OperationalError, match="readonly database"):
        conn.execute("UPDATE accounts SET status = 'revoked'")
    with pytest.raises(sqlite3.OperationalError, match="readonly database"):
        conn.execute("INSERT INTO applications VALUES ('x', 'x', 'low')")
    with pytest.raises(sqlite3.OperationalError):
        conn.execute("PRAGMA query_only = OFF")
        conn.execute("DELETE FROM accounts")


def test_only_executor_and_seeder_open_source_read_write():
    allowed = {"db.py", "executor.py", "seed.py"}
    offenders = []
    for path in APP_DIR.rglob("*.py"):
        if path.name in allowed:
            continue
        if re.search(r"\bopen_source_rw\b", path.read_text()):
            offenders.append(str(path.relative_to(APP_DIR)))
    assert offenders == []


def test_agent_and_detection_modules_only_use_read_only():
    for sub in ("agent", "detection"):
        for path in (APP_DIR / sub).rglob("*.py"):
            text = path.read_text()
            assert "open_source_rw" not in text and "sqlite3.connect" not in text, path
