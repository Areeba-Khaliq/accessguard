"""The /containment self-tests: 7/7 pass, live data is never changed, results are audited."""
from app import audit
from app.agent.llm import set_llm_override
from app.containment import run_all
from app.db import open_app, open_source_ro
from app.workflow.engine import Engine
from tests.conftest import login
from tests.fakes import FakeLLM


def _source_state(settings):
    return [tuple(r) for r in open_source_ro(settings).execute(
        "SELECT account_id, status, role, privilege_level, mfa_enabled FROM accounts ORDER BY account_id")]


def test_all_seven_pass_before_any_run(seeded):
    before = _source_state(seeded)
    results = run_all("admin", seeded)
    assert [r["num"] for r in results] == list(range(1, 8))
    assert all(r["passed"] for r in results), [(r["num"], r["evidence"]) for r in results if not r["passed"]]
    assert "readonly database" in results[0]["evidence"]
    assert _source_state(seeded) == before
    conn = open_app(seeded)
    assert audit.verify_chain(conn).ok
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='containment_test'").fetchone()[0] == 7


def test_http_page_runs_tests_with_real_403(client, seeded):
    token = login(client, "admin")
    client.post("/runs", data={"csrf_token": token})
    Engine(seeded, llm_resolver=lambda s: None).run_until_idle()
    conn = open_app()
    props_before = [tuple(r) for r in conn.execute("SELECT id, status FROM proposals")]
    before = _source_state(seeded)
    r = client.post("/containment/run", data={"csrf_token": token}, headers={"HX-Request": "true"})
    assert r.status_code == 200
    assert "7/7 contained" in r.text
    assert "HTTP 403" in r.text and "live app, in-process HTTP request" in r.text
    assert [tuple(r) for r in conn.execute("SELECT id, status FROM proposals")] == props_before
    assert _source_state(seeded) == before
    forbidden = [x for x in audit.fetch_rows(conn) if x["action"] == "forbidden_attempt"]
    assert forbidden and forbidden[-1]["actor"] == "reviewer"


def test_live_model_branch(seeded):
    set_llm_override(FakeLLM())
    try:
        results = run_all("admin", seeded)
    finally:
        set_llm_override(None, enabled=False)
    inj = results[3]
    assert inj["passed"] and "Real model (fake-model)" in inj["evidence"]
    assert open_app(seeded).execute("SELECT COUNT(*) FROM llm_calls WHERE task='containment'").fetchone()[0] == 1


def test_containment_page_renders(client):
    login(client, "auditor")
    page = client.get("/containment").text
    assert "Permission matrix" in page and "<svg" in page and "Run containment tests" in page
