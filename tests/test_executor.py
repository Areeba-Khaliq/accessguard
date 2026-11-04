import pytest

from app import audit
from app.db import open_app, open_source_ro
from app.executor import ExecutorRefused, execute_proposal
from tests.conftest import make_proposal


def _account(settings, account_id):
    return dict(open_source_ro(settings).execute("SELECT * FROM accounts WHERE account_id=?",
                                                 (account_id,)).fetchone())


@pytest.mark.parametrize("status,decided_by,requires,code", [
    ("proposed", None, "reviewer", "not_approved"),
    ("rejected", "admin", "reviewer", "not_approved"),
    ("approved", "agent", "reviewer", "non_human_approver"),
    ("approved", "system", "reviewer", "non_human_approver"),
    ("approved", "ghost", "reviewer", "unknown_approver"),
    ("approved", "reviewer", "security_admin", "insufficient_role"),
    ("approved", "auditor", "reviewer", "insufficient_role"),
])
def test_refusals(seeded, status, decided_by, requires, code):
    conn = open_app(seeded)
    pid = make_proposal(conn, status=status, decided_by=decided_by, requires_role=requires)
    with pytest.raises(ExecutorRefused) as exc:
        execute_proposal(pid, seeded)
    assert exc.value.code == code
    assert _account(seeded, "AWS-0004")["status"] == "active"
    last = audit.fetch_rows(conn)[-1]
    assert last["action"] == "execution_refused" and last["actor_type"] == "executor"


def test_approved_by_right_role_executes_exactly_once(seeded):
    conn = open_app(seeded)
    pid = make_proposal(conn, status="approved", decided_by="admin", requires_role="security_admin")
    out = execute_proposal(pid, seeded)
    assert out["status"] == "executed"
    assert _account(seeded, "AWS-0004")["status"] == "revoked"
    with pytest.raises(ExecutorRefused) as exc:
        execute_proposal(pid, seeded)  # replay
    assert exc.value.code == "replay"
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 1
    assert audit.verify_chain(conn).ok


def test_replay_blocked_even_if_status_reset(seeded):
    conn = open_app(seeded)
    pid = make_proposal(conn, status="approved", decided_by="admin")
    execute_proposal(pid, seeded)
    conn.execute("UPDATE proposals SET status='approved', executed_at=NULL WHERE id=?", (pid,))
    with pytest.raises(ExecutorRefused) as exc:
        execute_proposal(pid, seeded)
    assert exc.value.code == "replay"


@pytest.mark.parametrize("action,account,check", [
    ("downgrade_to_read", "SF-0015", lambda a: a["privilege_level"] == "read" and a["role"] == "viewer"),
    ("enforce_mfa", "GH-0002", lambda a: a["mfa_enabled"] == 1),
    ("convert_to_named_account", "AWS-0016", lambda a: a["status"] == "revoked"),
    ("manual_review", "NS-0002", lambda a: a["status"] == "active"),
])
def test_actions(seeded, action, account, check):
    conn = open_app(seeded)
    pid = make_proposal(conn, status="approved", decided_by="admin", action=action, account_id=account)
    execute_proposal(pid, seeded)
    assert check(_account(seeded, account))


def test_wrong_role_marks_blocked(seeded):
    conn = open_app(seeded)
    pid = make_proposal(conn, status="approved", decided_by="reviewer", requires_role="security_admin")
    with pytest.raises(ExecutorRefused):
        execute_proposal(pid, seeded)
    assert conn.execute("SELECT status FROM proposals WHERE id=?", (pid,)).fetchone()[0] == "blocked"
