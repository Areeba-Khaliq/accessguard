"""Findings list and the finding detail page (with the approve/reject form)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from app.db import app_db
from app.detection.rules import RULES
from app.queries import APP_NAMES, accepted_risks, finding_detail, latest_run, list_findings
from app.security import User, require_role, require_user
from app.web import flash, render
from app.workflow.decisions import DecisionError, decide, why_cannot_decide

router = APIRouter()


@router.get("/findings")
def findings_page(request: Request, run: int | None = None, severity: str = "", app: str = "", rule: str = "",
                  status: str = "", sort: str = "score", dir: str = "desc", tab: str = "findings",
                  user: User = Depends(require_user)) -> Response:
    with app_db() as conn:
        current = conn.execute("SELECT * FROM review_runs WHERE id = ?", (run,)).fetchone() if run else latest_run(conn)
        rows, risks = [], []
        if current:
            rows = list_findings(conn, current["id"], severity, app, rule, status, sort, dir)
            risks = accepted_risks(conn, current["id"])
    return render(request, "findings.html", active="findings", run=dict(current) if current else None, rows=rows,
                  risks=risks, tab=tab, f={"severity": severity, "app": app, "rule": rule, "status": status,
                                           "sort": sort, "dir": dir},
                  rules=RULES, apps=APP_NAMES)


@router.get("/findings/{finding_id}")
def finding_page(request: Request, finding_id: int, user: User = Depends(require_user)) -> Response:
    with app_db() as conn:
        d = finding_detail(conn, finding_id)
    if d is None:
        raise HTTPException(404, f"Finding {finding_id} does not exist.")
    blocked = why_cannot_decide(user, d["proposal"], d["finding"]["severity"]) if d["proposal"] else "No proposal yet."
    return render(request, "finding.html", active="findings", d=d, blocked_reason=blocked)


@router.post("/findings/{finding_id}/decision")
def finding_decision(request: Request, finding_id: int, decision: str = Form(...), note: str = Form(""),
                     user: User = Depends(require_role("reviewer"))) -> Response:
    with app_db() as conn:
        prop = conn.execute("SELECT id FROM proposals WHERE finding_id = ?", (finding_id,)).fetchone()
        if prop is None:
            raise HTTPException(404, "This finding has no proposal yet.")
        try:
            status = decide(conn, user, prop["id"], decision, note)
        except DecisionError as exc:
            raise HTTPException(409, str(exc)) from exc
    if status == "approved":
        flash(request, "Approved. The Executor will apply the (simulated) change in a moment; see the audit log.")
    else:
        flash(request, "Rejected. No change will be made.", "warn")
    return RedirectResponse(f"/findings/{finding_id}", status_code=303)
