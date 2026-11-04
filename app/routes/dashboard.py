"""Dashboard."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response

from app.security import User, require_user
from app.web import render

router = APIRouter()


@router.get("/")
def dashboard(request: Request, user: User = Depends(require_user)) -> Response:
    return render(request, "dashboard.html", active="dashboard")
