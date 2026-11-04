"""JSON API (session-authenticated, read-only) and the health endpoint. Interactive docs at /docs."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Request

from app import audit
from app.config import VERSION, get_settings
from app.db import app_db
from app.queries import dashboard_stats, finding_detail, latest_run, list_findings
from app.security import User, require_user
from app.workflow.views import duplicate_checks, run_view

router = APIRouter()


@router.get("/health", tags=["ops"])
def health(request: Request) -> dict:
    """Version, DB status, worker liveness and LLM status (never blocks on the network)."""
    s = get_settings()
    db_ok = True
    last_llm = None
    try:
        with app_db() as conn:
            conn.execute("SELECT 1 FROM audit_log LIMIT 1").fetchall()
            row = conn.execute("SELECT status, ts, model FROM llm_calls ORDER BY id DESC LIMIT 1").fetchone()
            last_llm = dict(row) if row else None
    except Exception:  # noqa: BLE001
        db_ok = False
    worker = getattr(request.app.state, "worker", None)
    reachable = None if not last_llm else last_llm["status"] != "error"
    return {
        "status": "ok" if db_ok else "degraded",
        "version": VERSION,
        "db_ok": db_ok,
        "worker_alive": bool(worker and worker.alive),
        "llm": {"configured": s.llm_configured, "reachable_last_call": reachable, "last_call": last_llm},
        "demo_mode": s.demo_mode,
    }


@router.get("/api/stats", tags=["api"])
def api_stats(user: User = Depends(require_user)) -> dict:
    with app_db() as conn:
        st = dashboard_stats(conn, get_settings())
    st["chain"] = st["chain"].as_dict()
    return st


@router.get("/api/runs", tags=["api"])
def api_runs(user: User = Depends(require_user)) -> list[dict]:
    with app_db() as conn:
        return [dict(r) for r in conn.execute("SELECT id, status, created_by, created_at, finished_at, input_hash, "
                                              "llm_allowed FROM review_runs ORDER BY id DESC LIMIT 100")]


@router.get("/api/runs/{run_id}", tags=["api"])
def api_run(run_id: int, user: User = Depends(require_user)) -> dict:
    with app_db() as conn:
        v = run_view(conn, run_id, get_settings())
        if v is None:
            raise HTTPException(404, "run not found")
        v["duplicate_checks"] = duplicate_checks(conn, run_id)
    v["run"].pop("summary_json", None)
    return v


@router.get("/api/findings", tags=["api"])
def api_findings(run: int | None = None, severity: str = "", app: str = "", rule: str = "", status: str = "",
                 user: User = Depends(require_user)) -> list[dict]:
    with app_db() as conn:
        r = conn.execute("SELECT id FROM review_runs WHERE id = ?", (run,)).fetchone() if run else latest_run(conn)
        if r is None:
            return []
        rows = list_findings(conn, r["id"], severity, app, rule, status)
    for row in rows:
        row["evidence"] = json.loads(row.pop("evidence_json"))
    return rows


@router.get("/api/findings/{finding_id}", tags=["api"])
def api_finding(finding_id: int, user: User = Depends(require_user)) -> dict:
    with app_db() as conn:
        d = finding_detail(conn, finding_id)
    if d is None:
        raise HTTPException(404, "finding not found")
    d["finding"].pop("evidence_json", None)
    d["rule"] = {"name": d["rule"][0], "description": d["rule"][1]}
    return d


@router.get("/api/proposals", tags=["api"])
def api_proposals(status: str = "", user: User = Depends(require_user)) -> list[dict]:
    with app_db() as conn:
        sql = "SELECT * FROM proposals"
        args: list = []
        if status:
            sql += " WHERE status = ?"
            args.append(status)
        return [dict(r) for r in conn.execute(sql + " ORDER BY id DESC LIMIT 500", args)]


@router.get("/api/audit", tags=["api"])
def api_audit(limit: int = 100, offset: int = 0, user: User = Depends(require_user)) -> list[dict]:
    limit = max(1, min(limit, 500))
    with app_db() as conn:
        return [dict(r) | {"details": audit.details(r)} for r in conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?", (limit, max(0, offset)))]


@router.get("/api/audit/verify", tags=["api"])
def api_audit_verify(user: User = Depends(require_user)) -> dict:
    with app_db() as conn:
        return audit.verify_chain(conn).as_dict()
