"""Shared fixtures: every test gets its own temporary DATA_DIR and never touches the network."""
from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.seed import seed_all

TEST_PASSWORD = "test-pass-123"


@pytest.fixture
def settings(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("VULTR_INFERENCE_API_KEY", "")
    monkeypatch.setenv("VULTR_MODEL", "")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")
    monkeypatch.setenv("DEMO_MODE", "1")
    monkeypatch.setenv("DEMO_PASSWORD", TEST_PASSWORD)
    monkeypatch.setenv("STEP_DELAY", "0")
    get_settings.cache_clear()
    yield get_settings()
    get_settings.cache_clear()


@pytest.fixture
def seeded(settings):
    seed_all(settings)
    return settings


CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


def csrf_from(html: str) -> str:
    m = CSRF_RE.search(html)
    assert m, "no CSRF token in page"
    return m.group(1)


def login(client: TestClient, username: str, password: str = TEST_PASSWORD) -> str:
    """Log in through the real form and return the session's CSRF token."""
    page = client.get("/login")
    token = csrf_from(page.text)
    r = client.post("/login", data={"username": username, "password": password, "csrf_token": token,
                                    "next": "/"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    return csrf_from(client.get("/").text)


@pytest.fixture
def app(seeded):
    from app.main import create_app
    from app.security import rate_limiter

    rate_limiter.reset()
    return create_app(seeded, start_worker=False)


@pytest.fixture
def client(app):
    with TestClient(app) as c:
        yield c


def make_proposal(conn, *, status="proposed", decided_by=None, requires_role="reviewer",
                  action="revoke_access", account_id="AWS-0004", severity="high"):
    """Insert a run + finding + proposal directly (for executor tests)."""
    import uuid

    from app.db import utcnow

    run = conn.execute("INSERT INTO review_runs(status, created_by, created_at) VALUES ('awaiting_review',"
                       " 'test', ?)", (utcnow(),)).lastrowid
    fp = uuid.uuid4().hex
    fid = conn.execute(
        "INSERT INTO findings(run_id, rule_id, account_id, employee_id, app_key, severity, score, title,"
        " evidence_json, fingerprint) VALUES (?, 'R1', ?, NULL, 'aws', ?, 90, 'test', '{}', ?)",
        (run, account_id, severity, fp)).lastrowid
    pid = conn.execute(
        "INSERT INTO proposals(finding_id, action, target_account_id, rationale, status, requires_role,"
        " decided_by, idempotency_key) VALUES (?, ?, ?, 'test', ?, ?, ?, ?)",
        (fid, action, account_id, status, requires_role, decided_by, fp)).lastrowid
    return pid
