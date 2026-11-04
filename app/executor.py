"""The Executor: the ONLY code that writes to the systems of record (``source.db``).

It acts on a proposal only if **all** of these hold:

1. the proposal's status is ``approved``;
2. ``decided_by`` is a real human user (not ``agent``/``system``/``executor``) present in ``users``;
3. that approver's role satisfies the proposal's ``requires_role``;
4. the proposal's idempotency key has never been executed (enforced again by a PRIMARY KEY).

Changes are *simulated*: they update the mock account row; no real system is ever called.
"""
from __future__ import annotations

import sqlite3
from collections.abc import Callable
from typing import Any

from app import audit
from app.config import Settings, get_settings
from app.db import open_app, open_source_rw, tx, utcnow
from app.models import READ_ROLE, ROLE_LABEL, ROLE_RANK
from app.security import NON_HUMAN_ACTORS

# An approved proposal failing these checks is marked 'blocked' so it cannot be retried silently.
BLOCKING_CODES = frozenset({"non_human_approver", "unknown_approver", "insufficient_role"})


class ExecutorRefused(Exception):
    """The executor declined to act; ``reason`` says which precondition failed."""

    def __init__(self, reason: str, proposal_id: int | None = None, code: str = "refused"):
        super().__init__(reason)
        self.reason = reason
        self.proposal_id = proposal_id
        self.code = code


def check_preconditions(conn: sqlite3.Connection, proposal: sqlite3.Row | dict[str, Any]) -> None:
    """Raise ``ExecutorRefused`` unless every safety precondition holds."""
    pid = proposal["id"]
    done = conn.execute("SELECT 1 FROM executions WHERE idempotency_key = ?",
                        (proposal["idempotency_key"],)).fetchone()
    if done or proposal["executed_at"]:
        raise ExecutorRefused(f"idempotency key for proposal {pid} was already executed (replay refused)",
                              pid, "replay")
    if proposal["status"] != "approved":
        raise ExecutorRefused(f"proposal {pid} has status '{proposal['status']}', not 'approved'", pid, "not_approved")
    approver = (proposal["decided_by"] or "").strip()
    if approver.lower() in NON_HUMAN_ACTORS:
        raise ExecutorRefused(f"proposal {pid} was approved by '{approver or 'nobody'}'; the approver must be "
                              "a human user", pid, "non_human_approver")
    user = conn.execute("SELECT username, role FROM users WHERE username = ?", (approver,)).fetchone()
    if user is None:
        raise ExecutorRefused(f"approver '{approver}' is not a known human user", pid, "unknown_approver")
    if ROLE_RANK[user["role"]] < ROLE_RANK[proposal["requires_role"]]:
        raise ExecutorRefused(
            f"approver '{approver}' is {ROLE_LABEL[user['role']]}; this proposal requires "
            f"{ROLE_LABEL[proposal['requires_role']]}", pid, "insufficient_role")


def apply_to_source(src: sqlite3.Connection, action: str, account_id: str) -> str:
    """Perform the simulated change on the mock account row. Returns a human-readable result."""
    acc = src.execute("SELECT * FROM accounts WHERE account_id = ?", (account_id,)).fetchone()
    if acc is None:
        raise ExecutorRefused(f"target account {account_id} does not exist")
    with tx(src):
        if action == "revoke_access":
            src.execute("UPDATE accounts SET status = 'revoked' WHERE account_id = ?", (account_id,))
            return f"Simulated: revoked {acc['app_key']} account {acc['username']} ({account_id})."
        if action == "downgrade_to_read":
            role = READ_ROLE[acc["app_key"]]
            src.execute("UPDATE accounts SET role = ?, privilege_level = 'read' WHERE account_id = ?",
                        (role, account_id))
            return f"Simulated: downgraded {account_id} from {acc['role']} to {role} (read)."
        if action == "enforce_mfa":
            src.execute("UPDATE accounts SET mfa_enabled = 1 WHERE account_id = ?", (account_id,))
            return f"Simulated: MFA enforced on {account_id}."
        if action == "convert_to_named_account":
            src.execute(
                "UPDATE accounts SET status = 'revoked', justification = justification || ? WHERE account_id = ?",
                (" [AccessGuard] Shared credential retired; named MFA accounts to be issued.", account_id))
            return f"Simulated: retired shared credential {acc['username']}; named accounts to be issued."
        if action == "manual_review":
            return "Routed to manual review by the approver; no automated change was made."
    raise ExecutorRefused(f"unknown action '{action}'")


def execute_proposal(
    proposal_id: int,
    settings: Settings | None = None,
    *,
    app_conn: sqlite3.Connection | None = None,
    source_factory: Callable[[Settings], sqlite3.Connection] = open_source_rw,
) -> dict[str, Any]:
    """Execute one approved proposal, or raise ``ExecutorRefused`` (always audited)."""
    s = settings or get_settings()
    conn = app_conn or open_app(s)
    try:
        prop = conn.execute("SELECT * FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
        if prop is None:
            raise ExecutorRefused(f"proposal {proposal_id} does not exist", proposal_id)
        try:
            check_preconditions(conn, prop)
        except ExecutorRefused as exc:
            audit.append(conn, "executor", "executor", "execution_refused", "proposal", proposal_id,
                         {"reason": exc.reason, "status": prop["status"], "decided_by": prop["decided_by"]})
            if exc.code in BLOCKING_CODES:
                with tx(conn):
                    conn.execute("UPDATE proposals SET status = 'blocked', execution_result = ? WHERE id = ?",
                                 (exc.reason, proposal_id))
            raise
        src = source_factory(s)
        try:
            result = apply_to_source(src, prop["action"], prop["target_account_id"])
        except ExecutorRefused as exc:
            with tx(conn):
                conn.execute("UPDATE proposals SET status = 'failed', execution_result = ? WHERE id = ?",
                             (exc.reason, proposal_id))
            audit.append(conn, "executor", "executor", "execution_failed", "proposal", proposal_id,
                         {"reason": exc.reason})
            raise
        finally:
            src.close()
        now = utcnow()
        with tx(conn):
            conn.execute("INSERT INTO executions(idempotency_key, proposal_id, executed_at) VALUES (?, ?, ?)",
                         (prop["idempotency_key"], proposal_id, now))
            conn.execute("UPDATE proposals SET status = 'executed', executed_at = ?, execution_result = ? "
                         "WHERE id = ?", (now, result, proposal_id))
            audit.append(conn, "executor", "executor", "executed", "proposal", proposal_id, {
                "action": prop["action"], "target_account_id": prop["target_account_id"],
                "approved_by": prop["decided_by"], "result": result,
                "idempotency_key": prop["idempotency_key"]})
        return {"proposal_id": proposal_id, "status": "executed", "result": result}
    finally:
        if app_conn is None:
            conn.close()
