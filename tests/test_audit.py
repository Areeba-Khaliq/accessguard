import sqlite3

import pytest

from app import audit
from app.db import open_app


def _chain(conn, n=5):
    for i in range(n):
        audit.append(conn, "tester", "human", "did_thing", "thing", i, {"i": i})


def test_valid_chain_verifies(seeded):
    conn = open_app(seeded)
    _chain(conn)
    res = audit.verify_chain(conn)
    assert res.ok and res.count == 6  # 5 + the seed entry


def test_mutation_detected_at_exact_index(seeded):
    conn = open_app(seeded)
    _chain(conn)
    rows = audit.fetch_rows(conn)
    rows[3]["details_json"] = '{"i":999}'
    res = audit.verify_rows(rows)
    assert not res.ok and res.broken_index == 3 and res.broken_id == rows[3]["id"]


def test_deletion_detected(seeded):
    conn = open_app(seeded)
    _chain(conn)
    rows = audit.fetch_rows(conn)
    del rows[2]
    res = audit.verify_rows(rows)
    assert not res.ok and res.broken_index == 2


def test_update_and_delete_triggers_abort(seeded):
    conn = open_app(seeded)
    _chain(conn, 1)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute("UPDATE audit_log SET actor = 'mallory'")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute("DELETE FROM audit_log")
    assert audit.verify_chain(conn).ok


def test_invalid_actor_type_rejected(seeded):
    with pytest.raises(ValueError):
        audit.append(open_app(seeded), "x", "robot", "x")
