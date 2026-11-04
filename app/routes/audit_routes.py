"""Audit log viewer and chain verification."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from app import audit
from app.db import app_db
from app.security import User, require_user
from app.web import is_htmx, render

router = APIRouter()
PAGE = 50


@router.get("/audit")
def audit_page(request: Request, actor_type: str = "", action: str = "", page: int = 1,
               user: User = Depends(require_user)) -> Response:
    page = max(1, page)
    where, args = [], []
    if actor_type in audit.ACTOR_TYPES:
        where.append("actor_type = ?")
        args.append(actor_type)
    if action:
        where.append("action = ?")
        args.append(action)
    clause = f"WHERE {' AND '.join(where)}" if where else ""
    with app_db() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM audit_log {clause}", args).fetchone()[0]
        rows = [dict(r) | {"details": audit.details(r)} for r in conn.execute(
            f"SELECT * FROM audit_log {clause} ORDER BY id DESC LIMIT ? OFFSET ?", [*args, PAGE, (page - 1) * PAGE])]
        actions = [r[0] for r in conn.execute("SELECT DISTINCT action FROM audit_log ORDER BY action")]
    return render(request, "audit.html", active="audit", rows=rows, total=total, page=page,
                  pages=max(1, (total + PAGE - 1) // PAGE), actor_type=actor_type, action=action, actions=actions)


@router.get("/audit/verify")
def audit_verify(request: Request, user: User = Depends(require_user)) -> Response:
    with app_db() as conn:
        result = audit.verify_chain(conn)
        audit.append(conn, user.username, "human", "audit_chain_verified", "audit_log", "chain",
                     {"ok": result.ok, "entries_checked": result.count, "broken_index": result.broken_index})
    if is_htmx(request):
        return render(request, "_verify_result.html", r=result)
    return JSONResponse(result.as_dict())
