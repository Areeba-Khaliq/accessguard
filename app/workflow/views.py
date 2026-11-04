"""Read models for the run page, progress partial, dashboard and API (no writes)."""
from __future__ import annotations

import json
import sqlite3
from typing import Any

from app import audit
from app.config import Settings


def _count(conn: sqlite3.Connection, sql: str, *args: Any) -> int:
    return conn.execute(sql, args).fetchone()[0]


def recovery_info(conn: sqlite3.Connection, run_id: int) -> dict[str, Any] | None:
    """Data for the 'Recovered' banner, or None if this run never had to be resumed."""
    rows = conn.execute("SELECT * FROM audit_log WHERE entity_type = 'run' AND entity_id = ? AND action IN "
                        "('worker_resumed','crash_injected') ORDER BY id", (str(run_id),)).fetchall()
    resumes = [audit.details(r) | {"ts": r["ts"]} for r in rows if r["action"] == "worker_resumed"]
    if not resumes:
        return None
    crashes = [audit.details(r) | {"ts": r["ts"]} for r in rows if r["action"] == "crash_injected"]
    findings = _count(conn, "SELECT COUNT(*) FROM findings WHERE run_id = ?", run_id)
    return {
        "resumes": resumes,
        "crashes": crashes,
        "first": resumes[0],
        "findings": findings,
        **duplicate_checks(conn, run_id),
    }


def duplicate_checks(conn: sqlite3.Connection, run_id: int) -> dict[str, int]:
    """Idempotency evidence: explanations/model calls vs unique findings, and duplicate counts (all should be 0)."""
    return {
        "explain_calls": _count(conn, "SELECT COUNT(*) FROM llm_calls WHERE run_id = ? AND task = 'explain'", run_id),
        "explanations": _count(conn, "SELECT COUNT(*) FROM explanations e JOIN findings f ON f.id = e.finding_id "
                                     "WHERE f.run_id = ?", run_id),
        "unique_findings": _count(conn, "SELECT COUNT(DISTINCT fingerprint) FROM findings WHERE run_id = ?", run_id),
        "duplicate_findings": _count(conn, "SELECT COUNT(*) - COUNT(DISTINCT fingerprint) FROM findings "
                                           "WHERE run_id = ?", run_id),
        "duplicate_proposals": _count(conn, "SELECT COUNT(*) - COUNT(DISTINCT p.finding_id) FROM proposals p "
                                            "JOIN findings f ON f.id = p.finding_id WHERE f.run_id = ?", run_id),
        "duplicate_calls": _count(conn, "SELECT COUNT(*) FROM (SELECT fingerprint FROM llm_calls WHERE run_id = ? "
                                        "AND task = 'explain' GROUP BY fingerprint HAVING COUNT(*) > 1)", run_id),
    }


def _phase(key: str, label: str, status: str, detail: str, done: int | None = None,
           total: int | None = None) -> dict[str, Any]:
    return {"key": key, "label": label, "status": status, "detail": detail, "done": done, "total": total}


def run_view(conn: sqlite3.Connection, run_id: int, settings: Settings) -> dict[str, Any] | None:
    """Everything the run page and the progress partial show."""
    run = conn.execute("SELECT * FROM review_runs WHERE id = ?", (run_id,)).fetchone()
    if run is None:
        return None
    run = dict(run)
    steps = [dict(r) for r in conn.execute("SELECT * FROM run_steps WHERE run_id = ? ORDER BY id", (run_id,))]
    by = {(s["step_name"], s["item_key"]): s for s in steps}

    def st(name: str) -> str:
        s = by.get((name, ""))
        return s["status"] if s else "waiting"

    def phase_status(raw: str) -> str:
        return {"done": "done", "in_progress": "active", "pending": "active", "failed": "failed"}.get(raw, "waiting")

    snap = by.get(("snapshot", ""))
    snap_res = json.loads(snap["result_json"]) if snap and snap["result_json"] else {}
    det = by.get(("detect", ""))
    det_res = json.loads(det["result_json"]) if det and det["result_json"] else {}
    findings = _count(conn, "SELECT COUNT(*) FROM findings WHERE run_id = ?", run_id)
    enrich_steps = [s for s in steps if s["step_name"] == "enrich"]
    enrich_done = sum(1 for s in enrich_steps if s["status"] == "done")
    propose_done = sum(1 for s in steps if s["step_name"] == "propose" and s["status"] == "done")
    llm_expl = _count(conn, "SELECT COUNT(*) FROM explanations e JOIN findings f ON f.id = e.finding_id WHERE "
                            "f.run_id = ? AND e.source = 'llm'", run_id)
    tmpl_expl = _count(conn, "SELECT COUNT(*) FROM explanations e JOIN findings f ON f.id = e.finding_id WHERE "
                             "f.run_id = ? AND e.source = 'template'", run_id)
    props = {r["status"]: r["n"] for r in conn.execute(
        "SELECT p.status, COUNT(*) AS n FROM proposals p JOIN findings f ON f.id = p.finding_id WHERE f.run_id = ? "
        "GROUP BY p.status", (run_id,))}
    total_props = sum(props.values())
    decided = total_props - props.get("proposed", 0)
    exec_steps = [s for s in steps if s["step_name"] == "execute"]
    calls_run = _count(conn, "SELECT COUNT(*) FROM llm_calls WHERE run_id = ?", run_id)
    detected = det and det["status"] == "done"

    enrich_status = "waiting"
    if detected:
        enrich_status = "done" if findings == 0 or enrich_done == findings else "active"
    propose_status = "waiting"
    if detected:
        propose_status = "done" if findings == 0 or propose_done == findings else (
            "active" if enrich_done else "waiting")
    review_status = "waiting"
    if run["status"] == "awaiting_review":
        review_status = "active"
    elif run["status"] == "completed":
        review_status = "done"
    exec_done = sum(1 for s in exec_steps if s["status"] == "done")
    exec_status = "waiting"
    if exec_steps:
        exec_status = "done" if exec_done == len(exec_steps) else "active"
    elif run["status"] == "completed":
        exec_status = "done"

    model_label = "Vultr Serverless Inference" if settings.llm_configured and run["llm_allowed"] else "templates"
    phases = [
        _phase("snapshot", "Snapshot systems of record", phase_status(st("snapshot")),
               f"{snap_res.get('active_accounts', '…')} active accounts · input hash "
               f"{(run['input_hash'] or '')[:12] or '…'}" if snap_res else "Read-only snapshot of HR + 6 apps"),
        _phase("detect", "Detect with rules R1–R10", phase_status(st("detect")),
               f"{det_res.get('findings', 0)} findings · {det_res.get('accepted_risks', 0)} accepted risk(s)"
               if det_res else "Deterministic rules, no model involved"),
        _phase("enrich", "Explain each finding", enrich_status,
               f"{enrich_done}/{findings} explained via {model_label} · {llm_expl} LLM · {tmpl_expl} template",
               enrich_done, findings),
        _phase("propose", "Propose fixes + draft tickets", propose_status,
               f"{propose_done}/{findings} proposals (deterministic action per rule)", propose_done, findings),
        _phase("summarize", "Executive summary", phase_status(st("summarize")),
               f"Written ({run['executive_summary_source']})" if run["executive_summary"] else "After all proposals"),
        _phase("review", "Human review", review_status,
               f"{decided}/{total_props} proposals decided by humans", decided, total_props),
        _phase("execute", "Executor applies approved fixes", exec_status,
               f"{props.get('executed', 0)} executed · {props.get('approved', 0)} queued · "
               f"{props.get('blocked', 0) + props.get('failed', 0)} blocked/failed"),
    ]
    open_steps = sum(1 for s in steps if s["status"] in ("pending", "in_progress"))
    current = next((s for s in steps if s["status"] == "in_progress"), None) or next(
        (s for s in steps if s["status"] == "pending"), None)
    return {
        "run": run,
        "phases": phases,
        "findings": findings,
        "proposals": props,
        "total_proposals": total_props,
        "decided": decided,
        "steps_total": len(steps),
        "steps_done": sum(1 for s in steps if s["status"] == "done"),
        "current_step": f"{current['step_name']}:{current['item_key']}".rstrip(":") if current else None,
        "llm_calls": calls_run,
        "llm_budget": settings.max_llm_calls_per_run,
        "polling": run["status"] in ("pending", "running") or open_steps > 0,
        "recovery": recovery_info(conn, run_id),
        "failed_steps": [s for s in steps if s["status"] == "failed"],
    }
