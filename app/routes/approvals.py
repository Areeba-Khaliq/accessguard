"""Approval queue with bulk decisions for non-critical items (each decision individually audited)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from app.db import app_db
from app.queries import latest_run, pending_proposals
from app.security import Forbidden, User, require_role, require_user
from app.web import flash, render
from app.workflow.decisions import DecisionError, decide, why_cannot_decide

router = APIRouter()


@router.get("/approvals")
def approvals_page(request: Request, user: User = Depends(require_user)) -> Response:
    with app_db() as conn:
        run = latest_run(conn)
        items = pending_proposals(conn, run["id"]) if run else []
    for it in items:
        it["blocked_reason"] = why_cannot_decide(user, it, it["severity"])
        it["bulk_ok"] = it["requires_role"] == "reviewer" and it["severity"] != "critical" and not it["blocked_reason"]
    return render(request, "approvals.html", active="approvals", run=dict(run) if run else None, items=items)


@router.post("/approvals/bulk")
async def approvals_bulk(request: Request, decision: str = Form(...), note: str = Form(""),
                         user: User = Depends(require_role("reviewer"))) -> Response:
    form = await request.form()
    ids = [int(v) for v in form.getlist("proposal_id") if str(v).isdigit()]
    if not ids:
        flash(request, "Select at least one proposal.", "warn")
        return RedirectResponse("/approvals", status_code=303)
    if decision not in ("approve", "reject"):
        raise HTTPException(400, "decision must be approve or reject")
    done, skipped = 0, []
    with app_db() as conn:
        for pid in ids:
            row = conn.execute("SELECT p.requires_role, f.severity FROM proposals p JOIN findings f "
                               "ON f.id = p.finding_id WHERE p.id = ?", (pid,)).fetchone()
            if row is None or row["severity"] == "critical" or row["requires_role"] != "reviewer":
                skipped.append(f"#{pid} (critical or Security Admin item: decide individually)")
                continue
            try:
                decide(conn, user, pid, decision, note or "bulk decision")
                done += 1
            except (DecisionError, Forbidden) as exc:
                skipped.append(f"#{pid} ({exc})")
    msg = f"{done} proposal(s) {'approved' if decision == 'approve' else 'rejected'}, each audited individually."
    if skipped:
        msg += " Skipped: " + "; ".join(skipped)
    flash(request, msg, "ok" if not skipped else "warn")
    return RedirectResponse("/approvals", status_code=303)
