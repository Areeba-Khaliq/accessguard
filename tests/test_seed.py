import json
import sqlite3
from datetime import date

from app.db import open_app, open_source_ro
from app.seed import build_dataset, reset_demo


def test_dataset_is_deterministic():
    d = date(2026, 1, 15)
    assert build_dataset(d) == build_dataset(d)


def test_counts_match_spec(seeded):
    src = open_source_ro(seeded)
    n_emp = src.execute("SELECT COUNT(*) FROM employees").fetchone()[0]
    n_acc = src.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]
    n_apps = src.execute("SELECT COUNT(*) FROM applications").fetchone()[0]
    contractors = src.execute("SELECT COUNT(*) FROM employees WHERE employment_type='contractor'").fetchone()[0]
    terminated = src.execute("SELECT COUNT(*) FROM employees WHERE status='terminated'").fetchone()[0]
    depts = {r[0] for r in src.execute("SELECT DISTINCT department FROM employees")}
    assert 40 <= n_emp <= 50
    assert 165 <= n_acc <= 195
    assert n_apps == 6
    assert 4 <= contractors <= 7
    assert 3 <= terminated <= 6
    assert depts == {"Engineering", "Finance", "Sales", "Marketing", "HR", "IT/Security"}


def test_ground_truth_written(seeded):
    gt = json.loads(seeded.ground_truth_path.read_text())
    scenarios = {p["scenario"] for p in gt["planted"]}
    assert scenarios == set(range(1, 14))
    for p in gt["planted"]:
        assert {"account_id", "expected_rule_ids", "expected_min_severity"} <= p.keys()


def test_seed_users_and_audit(seeded):
    conn = open_app(seeded)
    users = {r["username"]: r["role"] for r in conn.execute("SELECT username, role FROM users")}
    assert users == {"reviewer": "reviewer", "admin": "security_admin", "auditor": "viewer"}
    assert conn.execute("SELECT action FROM audit_log").fetchone()["action"] == "demo_seeded"


def test_reset_restores_pristine_state(seeded):
    conn = sqlite3.connect(seeded.source_db_path)
    conn.execute("UPDATE accounts SET status='revoked'")
    conn.commit()
    conn.close()
    reset_demo(seeded, actor="admin")
    src = open_source_ro(seeded)
    assert src.execute("SELECT COUNT(*) FROM accounts WHERE status='active'").fetchone()[0] > 100


def test_empty_env_values_use_defaults(monkeypatch):
    from app.config import Settings

    for k in ("STEP_DELAY", "MAX_RUNS_PER_HOUR", "MINUTES_PER_MANUAL_FINDING", "DEMO_MODE", "DATA_DIR"):
        monkeypatch.setenv(k, "")
    s = Settings()
    assert s.max_runs_per_hour == 6 and s.minutes_per_manual_finding == 12 and s.demo_mode is True
