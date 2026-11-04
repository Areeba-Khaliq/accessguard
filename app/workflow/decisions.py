"""Human decisions on proposals. The only path by which a proposal becomes 'approved'."""
from __future__ import annotations

import sqlite3

from app import audit
from app.db import tx, utcnow
from app.models import ROLE_LABEL
from app.security import Forbidden, User, record_forbidden
from app.workflow.engine import WAKE, advance, queue_execution


class DecisionError(Exception):
    """The decision cannot be applied (e.g. the proposal was already decided)."""


def why_cannot_decide(user: User, proposal: sqlite3.Row | dict, severity: str) -> str | None:
    """Human-readable reason this user may not decide this proposal, or None if they may."""
    if proposal["status"] != "proposed":
        return f"Already {proposal['status']} by {proposal['decided_by'] or 'nobody'}."
    if not user.has_role("reviewer"):
        return f"Your role ({user.role_label}) is read-only. Reviewers and Security Admins decide proposals."
    if not user.has_role(proposal["requires_role"]):
        why = "the finding is critical" if severity == "critical" else "it is a separation-of-duties conflict"
        return (f"This proposal requires a {ROLE_LABEL[proposal['requires_role']]} because {why}. "
                f"You are a {user.role_label}.")
    return None


def decide(conn: sqlite3.Connection, user: User, proposal_id: int, decision: str, note: str = "") -> str:
    """Approve or reject one proposal (role-checked and audited). Returns the new status."""
    if decision not in ("approve", "reject"):
        raise DecisionError("decision must be 'approve' or 'reject'")
    row = conn.execute("SELECT p.*, f.severity, f.run_id FROM proposals p JOIN findings f ON f.id = p.finding_id "
                       "WHERE p.id = ?", (proposal_id,)).fetchone()
    if row is None:
        raise DecisionError(f"proposal {proposal_id} does not exist")
    if row["status"] != "proposed":
        raise DecisionError(f"proposal {proposal_id} is already {row['status']}")
    reason = why_cannot_decide(user, row, row["severity"])
    if reason:
        record_forbidden(user, f"{decision} proposal {proposal_id}", reason, "proposal", proposal_id)
        raise Forbidden(reason)
    note = (note or "").strip()[:500]
    new_status = "approved" if decision == "approve" else "rejected"
    with tx(conn):
        cur = conn.execute("UPDATE proposals SET status = ?, decided_by = ?, decided_at = ?, decision_note = ? "
                           "WHERE id = ? AND status = 'proposed'", (new_status, user.username, utcnow(), note,
                                                                     proposal_id))
        if cur.rowcount != 1:
            raise DecisionError(f"proposal {proposal_id} was decided concurrently")
        audit.append(conn, user.username, "human", f"proposal_{new_status}", "proposal", proposal_id,
                     {"finding_id": row["finding_id"], "action": row["action"], "role": user.role,
                      "requires_role": row["requires_role"], "note": note})
        if new_status == "approved":
            queue_execution(conn, row["run_id"], proposal_id)
    advance(conn, row["run_id"])
    WAKE.set()
    return new_status
