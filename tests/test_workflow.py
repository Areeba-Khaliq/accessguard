"""Durable workflow: full runs, crash and resume with zero duplicates, retries, approvals, budgets."""
import json

import pytest

from app import audit
from app.db import open_app, set_setting
from app.workflow.engine import CRASH_SETTING, Engine, SimulatedCrash, queue_execution, start_run
from app.workflow.steps import STEPS
from tests.fakes import DownLLM, FakeLLM


def _crash(code):
    raise SimulatedCrash(code)


def _counts(conn, run_id):
    q = lambda sql: conn.execute(sql, (run_id,)).fetchone()[0]  # noqa: E731
    return {
        "findings": q("SELECT COUNT(*) FROM findings WHERE run_id=?"),
        "distinct_fp": q("SELECT COUNT(DISTINCT fingerprint) FROM findings WHERE run_id=?"),
        "proposals": q("SELECT COUNT(*) FROM proposals p JOIN findings f ON f.id=p.finding_id WHERE f.run_id=?"),
        "explanations": q("SELECT COUNT(*) FROM explanations e JOIN findings f ON f.id=e.finding_id WHERE f.run_id=?"),
        "explain_calls": q("SELECT COUNT(*) FROM llm_calls WHERE run_id=? AND task='explain'"),
        "dup_calls": q("SELECT COUNT(*) FROM (SELECT fingerprint FROM llm_calls WHERE run_id=? AND task='explain' "
                       "GROUP BY fingerprint HAVING COUNT(*) > 1)"),
    }


def test_full_run_without_api_key_uses_templates(seeded):
    run_id = start_run("admin", seeded)
    Engine(seeded, llm_resolver=lambda s: None).run_until_idle()
    conn = open_app(seeded)
    run = conn.execute("SELECT * FROM review_runs WHERE id=?", (run_id,)).fetchone()
    assert run["status"] == "awaiting_review" and run["input_hash"] and run["executive_summary"]
    c = _counts(conn, run_id)
    assert c["findings"] == c["proposals"] == c["explanations"] == 12
    assert conn.execute("SELECT COUNT(*) FROM llm_calls").fetchone()[0] == 0
    assert {r[0] for r in conn.execute("SELECT source FROM explanations")} == {"template"}
    assert audit.verify_chain(conn).ok


def test_crash_after_n_enrich_steps_resumes_without_duplicates(seeded):
    fake = FakeLLM()
    conn = open_app(seeded)
    set_setting(conn, CRASH_SETTING, "3")
    run_id = start_run("admin", seeded)
    with pytest.raises(SimulatedCrash):
        Engine(seeded, llm_resolver=lambda s: fake, exit_fn=_crash).run_until_idle()
    done_enrich = conn.execute("SELECT COUNT(*) FROM run_steps WHERE run_id=? AND step_name='enrich' AND "
                               "status='done'", (run_id,)).fetchone()[0]
    assert done_enrich == 3
    # "Restart the process": a brand-new engine recovers and finishes.
    engine = Engine(seeded, llm_resolver=lambda s: fake, exit_fn=_crash)
    resumed = engine.recover()
    assert resumed and resumed[0]["run_id"] == run_id
    assert resumed[0]["steps_done_before_restart"] >= 5  # snapshot, detect, 3 enrich (+ proposals)
    engine.run_until_idle()
    c = _counts(conn, run_id)
    assert conn.execute("SELECT status FROM review_runs WHERE id=?", (run_id,)).fetchone()[0] == "awaiting_review"
    assert c["findings"] == c["distinct_fp"] == c["proposals"] == c["explanations"] == 12
    assert c["explain_calls"] == c["findings"] == 12  # LLM calls == unique findings
    assert c["dup_calls"] == 0
    assert len([u for u in fake.calls if "Task: explain" in u]) == 12  # provider saw no duplicate either
    actions = [r["action"] for r in audit.fetch_rows(conn)]
    assert "crash_injected" in actions and "worker_resumed" in actions
    assert audit.verify_chain(conn).ok


def test_crash_in_the_middle_of_a_step_is_retried_once(seeded):
    def script(i, user):
        if i == 4:
            return SimulatedCrash("killed mid-call")
        return None

    fake = FakeLLM(script)
    run_id = start_run("admin", seeded)
    with pytest.raises(SimulatedCrash):
        Engine(seeded, llm_resolver=lambda s: fake).run_until_idle()
    conn = open_app(seeded)
    assert conn.execute("SELECT COUNT(*) FROM run_steps WHERE status='in_progress'").fetchone()[0] == 1
    engine = Engine(seeded, llm_resolver=lambda s: fake)
    resumed = engine.recover()
    assert resumed[0]["steps_reset"]
    engine.run_until_idle()
    c = _counts(conn, run_id)
    assert c["findings"] == c["proposals"] == c["explanations"] == c["explain_calls"] == 12
    assert c["dup_calls"] == 0


def test_transient_failure_is_retried_then_succeeds(seeded, monkeypatch):
    real = STEPS["detect"]
    attempts = {"n": 0}

    def flaky(ctx, item):
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise RuntimeError("source busy")
        return real(ctx, item)

    monkeypatch.setitem(STEPS, "detect", flaky)
    run_id = start_run("admin", seeded)
    Engine(seeded, llm_resolver=lambda s: None).run_until_idle()
    conn = open_app(seeded)
    assert conn.execute("SELECT status FROM review_runs WHERE id=?", (run_id,)).fetchone()[0] == "awaiting_review"
    assert conn.execute("SELECT attempts FROM run_steps WHERE run_id=? AND step_name='detect'",
                        (run_id,)).fetchone()[0] == 3


def test_three_failures_fail_the_run(seeded, monkeypatch):
    monkeypatch.setitem(STEPS, "detect", lambda ctx, item: (_ for _ in ()).throw(RuntimeError("boom")))
    run_id = start_run("admin", seeded)
    Engine(seeded, llm_resolver=lambda s: None).run_until_idle()
    conn = open_app(seeded)
    assert conn.execute("SELECT status FROM review_runs WHERE id=?", (run_id,)).fetchone()[0] == "failed"
    step = conn.execute("SELECT * FROM run_steps WHERE run_id=? AND step_name='detect'", (run_id,)).fetchone()
    assert step["status"] == "failed" and step["attempts"] == 3 and "boom" in step["error"]


def test_approve_execute_and_complete(seeded):
    run_id = start_run("admin", seeded)
    engine = Engine(seeded, llm_resolver=lambda s: None)
    engine.run_until_idle()
    conn = open_app(seeded)
    props = conn.execute("SELECT p.id FROM proposals p JOIN findings f ON f.id=p.finding_id WHERE f.run_id=?",
                         (run_id,)).fetchall()
    first, rest = props[0]["id"], [p["id"] for p in props[1:]]
    conn.execute("UPDATE proposals SET status='approved', decided_by='admin' WHERE id=?", (first,))
    queue_execution(conn, run_id, first)
    for pid in rest:
        conn.execute("UPDATE proposals SET status='rejected', decided_by='admin' WHERE id=?", (pid,))
    engine.run_until_idle()
    assert conn.execute("SELECT status FROM proposals WHERE id=?", (first,)).fetchone()[0] == "executed"
    assert conn.execute("SELECT status FROM review_runs WHERE id=?", (run_id,)).fetchone()[0] == "completed"


def test_second_run_reuses_cached_explanations(seeded):
    fake = FakeLLM()
    r1 = start_run("admin", seeded)
    Engine(seeded, llm_resolver=lambda s: fake).run_until_idle()
    calls_after_first = len(fake.calls)
    conn = open_app(seeded)
    conn.execute("UPDATE proposals SET status='rejected', decided_by='admin'")
    Engine(seeded, llm_resolver=lambda s: fake).run_until_idle()
    r2 = start_run("admin", seeded)
    assert r2 != r1
    Engine(seeded, llm_resolver=lambda s: fake).run_until_idle()
    assert len(fake.calls) == calls_after_first + 1  # only the new executive summary
    assert conn.execute("SELECT COUNT(*) FROM explanations WHERE cached_from IS NOT NULL").fetchone()[0] == 12


def test_llm_call_budget_falls_back_to_templates(seeded, monkeypatch):
    monkeypatch.setattr(seeded, "max_llm_calls_per_run", 5)
    fake = FakeLLM()
    run_id = start_run("admin", seeded)
    Engine(seeded, llm_resolver=lambda s: fake).run_until_idle()
    conn = open_app(seeded)
    assert conn.execute("SELECT COUNT(*) FROM llm_calls WHERE run_id=?", (run_id,)).fetchone()[0] == 5
    sources = [r[0] for r in conn.execute("SELECT source FROM explanations")]
    assert sources.count("llm") == 5 and sources.count("template") == 7
    assert any(r["action"] == "llm_budget_exhausted" for r in audit.fetch_rows(conn))


def test_runs_per_hour_budget(seeded, monkeypatch):
    monkeypatch.setattr(seeded, "max_runs_per_hour", 1)
    monkeypatch.setattr(seeded, "vultr_inference_api_key", "set")
    fake = FakeLLM()
    start_run("admin", seeded)
    Engine(seeded, llm_resolver=lambda s: fake).run_until_idle()
    open_app(seeded).execute("UPDATE proposals SET status='rejected', decided_by='admin'")
    Engine(seeded, llm_resolver=lambda s: fake).run_until_idle()
    before = len(fake.calls)
    r2 = start_run("admin", seeded)
    Engine(seeded, llm_resolver=lambda s: fake).run_until_idle()
    conn = open_app(seeded)
    assert len(fake.calls) == before
    assert conn.execute("SELECT llm_allowed FROM review_runs WHERE id=?", (r2,)).fetchone()[0] == 0


def test_api_down_falls_back(seeded):
    run_id = start_run("admin", seeded)
    Engine(seeded, llm_resolver=lambda s: DownLLM()).run_until_idle()
    conn = open_app(seeded)
    rows = conn.execute("SELECT source, rejected_reason FROM explanations").fetchall()
    assert all(r["source"] == "template" and "unavailable" in r["rejected_reason"] for r in rows)
    assert conn.execute("SELECT COUNT(*) FROM llm_calls WHERE status='error' AND run_id=?",
                        (run_id,)).fetchone()[0] == 13


def test_start_run_is_idempotent_while_active(seeded):
    assert start_run("admin", seeded) == start_run("reviewer", seeded)


def test_summary_json_has_stats(seeded):
    run_id = start_run("admin", seeded)
    Engine(seeded, llm_resolver=lambda s: None).run_until_idle()
    s = json.loads(open_app(seeded).execute("SELECT summary_json FROM review_runs WHERE id=?",
                                            (run_id,)).fetchone()[0])
    assert s["findings"] == 12 and s["accepted_risks"] == 2 and s["by_severity"]["critical"] == 5
