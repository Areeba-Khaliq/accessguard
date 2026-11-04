"""Login / logout."""
from __future__ import annotations

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response

from app import audit
from app.config import get_settings
from app.db import app_db
from app.security import authenticate, client_ip, current_user, login_session, rate_limiter
from app.web import render

router = APIRouter()
LOGIN_LIMIT_PER_MINUTE = 10


def _safe_next(target: str | None) -> str:
    """Only allow same-site relative redirects after login."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return "/"


@router.get("/login")
def login_page(request: Request, next: str | None = None) -> Response:
    if current_user(request):
        return RedirectResponse(_safe_next(next), status_code=303)
    s = get_settings()
    return render(request, "login.html", next=_safe_next(next), demo_password=s.effective_demo_password)


@router.post("/login")
def login_submit(request: Request, username: str = Form(...), password: str = Form(...),
                 next: str = Form("/")) -> Response:
    s = get_settings()
    if not rate_limiter.allow(client_ip(request), "login", LOGIN_LIMIT_PER_MINUTE):
        return render(request, "login.html", status_code=429, error="Too many login attempts. Wait a minute.",
                      next=_safe_next(next), demo_password=s.effective_demo_password)
    user = authenticate(username.strip(), password)
    with app_db() as conn:
        if user is None:
            audit.append(conn, username.strip()[:64] or "anonymous", "human", "login_failed", "user",
                         username.strip()[:64], {"ip": client_ip(request)})
            return render(request, "login.html", status_code=401, error="Wrong username or password.",
                          next=_safe_next(next), demo_password=s.effective_demo_password)
        audit.append(conn, user.username, "human", "login", "user", user.id, {"role": user.role})
    login_session(request, user)
    return RedirectResponse(_safe_next(next), status_code=303)


@router.post("/logout")
def logout(request: Request) -> Response:
    request.session.clear()
    return RedirectResponse("/login", status_code=303)
