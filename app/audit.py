"""Tamper-evident, hash-chained, append-only audit log.

Each row stores ``hash = sha256(prev_hash || canonical_json(entry))`` where ``entry`` is the row's
content (timestamp, actor, actor type, action, entity, details). Changing, inserting or deleting any
row breaks every following link, and ``verify_rows`` reports the first broken position.
SQLite triggers (see ``app/models.py``) abort any UPDATE or DELETE on ``audit_log``; this module has
no update or delete code paths.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from app.db import tx, utcnow

GENESIS_HASH = "0" * 64
ACTOR_TYPES = ("agent", "human", "executor", "system")


def canonical_json(obj: Any) -> str:
    """Deterministic JSON encoding (sorted keys, no whitespace) used for hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _entry(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "ts": row["ts"],
        "actor": row["actor"],
        "actor_type": row["actor_type"],
        "action": row["action"],
        "entity_type": row["entity_type"],
        "entity_id": row["entity_id"],
        "details": row["details_json"],
    }


def compute_hash(prev_hash: str, row: Mapping[str, Any]) -> str:
    """Hash of one audit row chained to the previous row's hash."""
    return hashlib.sha256((prev_hash + canonical_json(_entry(row))).encode("utf-8")).hexdigest()


def append(
    conn: sqlite3.Connection,
    actor: str,
    actor_type: str,
    action: str,
    entity_type: str = "system",
    entity_id: str | int = "",
    details: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Append one entry to the chain inside a write transaction and return it."""
    if actor_type not in ACTOR_TYPES:
        raise ValueError(f"invalid actor_type {actor_type!r}")
    with tx(conn):
        last = conn.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = last["hash"] if last else GENESIS_HASH
        row: dict[str, Any] = {
            "ts": utcnow(),
            "actor": actor,
            "actor_type": actor_type,
            "action": action,
            "entity_type": entity_type,
            "entity_id": str(entity_id),
            "details_json": canonical_json(dict(details or {})),
        }
        row["prev_hash"] = prev_hash
        row["hash"] = compute_hash(prev_hash, row)
        cur = conn.execute(
            "INSERT INTO audit_log(ts, actor, actor_type, action, entity_type, entity_id, details_json,"
            " prev_hash, hash) VALUES (:ts, :actor, :actor_type, :action, :entity_type, :entity_id,"
            " :details_json, :prev_hash, :hash)",
            row,
        )
        row["id"] = cur.lastrowid
    return row


@dataclass(frozen=True)
class VerifyResult:
    """Outcome of walking the chain. ``broken_index`` is 0-based position in chain order."""

    ok: bool
    count: int
    broken_index: int | None = None
    broken_id: int | None = None
    reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "count": self.count,
            "broken_index": self.broken_index,
            "broken_id": self.broken_id,
            "reason": self.reason,
        }


def verify_rows(rows: Iterable[Mapping[str, Any]]) -> VerifyResult:
    """Verify a sequence of audit rows (in id order). Pure function, used on live data and copies."""
    prev = GENESIS_HASH
    count = 0
    for index, row in enumerate(rows):
        count += 1
        if row["prev_hash"] != prev:
            return VerifyResult(False, count, index, row["id"], "prev_hash does not match previous entry")
        expected = compute_hash(prev, row)
        if expected != row["hash"]:
            return VerifyResult(False, count, index, row["id"], "content hash mismatch (row was modified)")
        prev = row["hash"]
    return VerifyResult(True, count)


def fetch_rows(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """All audit rows in chain order as plain dicts."""
    return [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY id")]


def verify_chain(conn: sqlite3.Connection) -> VerifyResult:
    """Walk the live audit chain."""
    return verify_rows(fetch_rows(conn))


def details(row: Mapping[str, Any]) -> dict[str, Any]:
    """Decode a row's details JSON."""
    try:
        return json.loads(row["details_json"] or "{}")
    except (TypeError, ValueError):
        return {}
