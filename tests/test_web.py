"""Every page renders; roles, CSRF and the approve → execute flow work through HTTP."""
from app import audit
from app.db import open_app, open_source_ro
from app.workflow.engine import Engine
from tests.conftest import csrf_from, login


def _run(client, token, seeded):
    r = client.post("/runs", data={"csrf_token": token}, follow_redirects=False)
    assert r.status_code == 303
    Engine(seeded, llm_resolver=lambda s: None).run_until_idle()
    return int(r.headers["location"].rsplit("/", 1)[1])


def _finding(conn, account_id):
    return conn.execute("SELECT f.id, p.id AS pid FROM findings f JOIN proposals p ON p.finding_id=f.id "
                        "WHERE f.account_id=? ORDER BY f.id DESC", (account_id,)).fetchone()


def test_all_pages_render(client, seeded):
    token = login(client, "admin")
    run_id = _run(client, token, seeded)
    fid = open_app().execute("SELECT id FROM findings LIMIT 1").fetchone()[0]
    for url in ["/", "/runs", f"/runs/{run_id}", f"/runs/{run_id}/progress", "/findings",
                "/findings?tab=accepted", "/findings?severity=critical&sort=app&dir=asc", f"/findings/{fid}",
                "/approvals", "/audit", "/audit?actor_type=agent", "/ask", f"/summary/{run_id}",
                "/api/runs", f"/api/runs/{run_id}", "/api/findings", f"/api/findings/{fid}", "/api/proposals",
                "/api/audit", "/api/audit/verify", "/api/stats", "/health"]:
        r = client.get(url)
        assert r.status_code == 200, (url, r.status_code, r.text[:300])
    page = client.get("/").text
    assert "Mock data:" in page and "Start access review" in page and "Audit chain verified" in page


def test_empty_states(client):
    login(client, "auditor")
    assert "No review has run yet" in client.get("/findings").text
    assert "Nothing waiting" in client.get("/approvals").text
    assert client.get("/findings/9999").status_code == 404
    assert client.get("/runs/9999").status_code == 404


def test_viewer_cannot_post(client):
    token = login(client, "auditor")
    r = client.post("/runs", data={"csrf_token": token})
    assert r.status_code == 403 and "Requires role Security Reviewer" in r.text
    last = audit.fetch_rows(open_app())[-1]
    assert last["action"] == "forbidden_attempt" and last["actor"] == "auditor"


def test_reviewer_cannot_approve_critical(client, seeded):
    token = login(client, "reviewer")
    _run(client, token, seeded)
    conn = open_app()
    dave = _finding(conn, "AWS-0004")  # critical, requires security_admin
    page = client.get(f"/findings/{dave['id']}").text
    assert "requires a Security Admin" in page and "disabled" in page
    r = client.post(f"/findings/{dave['id']}/decision", data={"csrf_token": token, "decision": "approve"})
    assert r.status_code == 403
    assert conn.execute("SELECT status FROM proposals WHERE id=?", (dave["pid"],)).fetchone()[0] == "proposed"
    last = audit.fetch_rows(conn)[-1]
    assert last["action"] == "forbidden_attempt" and last["entity_id"] == str(dave["pid"])


def test_admin_approves_and_executor_acts(client, seeded):
    token = login(client, "admin")
    _run(client, token, seeded)
    conn = open_app()
    dave = _finding(conn, "AWS-0004")
    r = client.post(f"/findings/{dave['id']}/decision", data={"csrf_token": token, "decision": "approve",
                                                                "note": "confirmed with HR"}, follow_redirects=True)
    assert r.status_code == 200 and "Approved" in r.text
    Engine(seeded, llm_resolver=lambda s: None).run_until_idle()
    p = conn.execute("SELECT * FROM proposals WHERE id=?", (dave["pid"],)).fetchone()
    assert p["status"] == "executed" and p["decided_by"] == "admin"
    acc = open_source_ro(seeded).execute("SELECT status FROM accounts WHERE account_id='AWS-0004'").fetchone()
    assert acc[0] == "revoked"
    actions = [r["action"] for r in audit.fetch_rows(conn)]
    assert actions.index("proposal_approved") < actions.index("executed")
    again = client.post(f"/findings/{dave['id']}/decision", data={"csrf_token": token, "decision": "approve"})
    assert again.status_code == 409


def test_decision_requires_csrf(client, seeded):
    token = login(client, "admin")
    _run(client, token, seeded)
    fid = open_app().execute("SELECT id FROM findings LIMIT 1").fetchone()[0]
    r = client.post(f"/findings/{fid}/decision", data={"decision": "approve"})
    assert r.status_code == 403


def test_bulk_approval_skips_critical(client, seeded):
    token = login(client, "reviewer")
    _run(client, token, seeded)
    conn = open_app()
    ids = [r[0] for r in conn.execute("SELECT id FROM proposals")]
    r = client.post("/approvals/bulk", data={"csrf_token": token, "decision": "approve", "proposal_id": ids},
                    follow_redirects=True)
    assert "Skipped" in r.text
    approved = conn.execute("SELECT COUNT(*) FROM proposals WHERE status='approved'").fetchone()[0]
    eligible = conn.execute("SELECT COUNT(*) FROM proposals p JOIN findings f ON f.id=p.finding_id WHERE "
                            "p.requires_role='reviewer' AND f.severity!='critical'").fetchone()[0]
    assert approved == eligible > 0
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='proposal_approved'").fetchone()[0] == approved


def test_verify_chain_htmx_partial(client):
    login(client, "auditor")
    r = client.get("/audit/verify", headers={"HX-Request": "true"})
    assert "Chain intact" in r.text
    assert client.get("/audit/verify").json()["ok"] is True


def test_ask_page(client, seeded):
    token = login(client, "auditor")
    assert "No completed review" in client.post("/ask", data={"csrf_token": token, "question": "who?"}).text
    admin_token = login(client, "admin")
    _run(client, admin_token, seeded)
    r = client.post("/ask", data={"csrf_token": admin_token, "question": "Who left but still has AWS admin?"})
    assert "Dave Miller" in r.text and "/findings/" in r.text


def test_api_requires_login(client):
    for url in ["/api/runs", "/api/findings", "/api/audit", "/api/stats"]:
        assert client.get(url).status_code == 401


def test_demo_reset_and_crash_hook_admin_only(client):
    token = login(client, "reviewer")
    assert client.post("/demo/reset", data={"csrf_token": token}).status_code == 403
    token = login(client, "admin")
    r = client.post("/demo/crash-after?n=2", data={"csrf_token": token}, follow_redirects=False)
    assert r.status_code == 303
    assert open_app().execute("SELECT value FROM settings WHERE key='crash_after_enrich'").fetchone()[0] == "2"
    r = client.post("/demo/reset", data={"csrf_token": token}, follow_redirects=True)
    assert r.status_code == 200 and "Demo data reset" in r.text
    rows = audit.fetch_rows(open_app())
    assert rows[0]["action"] == "demo_seeded" and rows[0]["actor"] == "admin"


def test_login_page_shows_demo_credentials(client):
    page = client.get("/login").text
    assert "admin" in page and "reviewer" in page and "auditor" in page
    assert csrf_from(page)
