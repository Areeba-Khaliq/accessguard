"""Containment page: live self-tests, permission matrix and architecture diagram."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response

from app.containment import PERMISSION_MATRIX, run_all
from app.security import User, client_ip, rate_limiter, require_user
from app.web import is_htmx, render

router = APIRouter()


@router.get("/containment")
def containment_page(request: Request, user: User = Depends(require_user)) -> Response:
    return render(request, "containment.html", active="containment", matrix=PERMISSION_MATRIX, results=None)


@router.post("/containment/run")
def containment_run(request: Request, user: User = Depends(require_user)) -> Response:
    if not rate_limiter.allow(client_ip(request), "containment", 6):
        raise HTTPException(429, "Containment tests were run several times in the last minute. Wait a moment.")
    results = run_all(user.username, app=request.app)
    template = "_containment_results.html" if is_htmx(request) else "containment.html"
    return render(request, template, active="containment", matrix=PERMISSION_MATRIX, results=results)
