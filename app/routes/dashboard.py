"""Dashboard."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response

from app.config import get_settings
from app.db import app_db
from app.queries import dashboard_stats
from app.security import User, require_user
from app.web import render

router = APIRouter()


@router.get("/")
def dashboard(request: Request, user: User = Depends(require_user)) -> Response:
    s = get_settings()
    with app_db() as conn:
        stats = dashboard_stats(conn, s)
    return render(request, "dashboard.html", active="dashboard", s=stats, can_start=user.has_role("reviewer"),
                  is_admin=user.has_role("security_admin"))
