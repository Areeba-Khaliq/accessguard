"""Template rendering helpers shared by all HTML routes."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from app.config import VERSION, get_settings
from app.models import ROLE_LABEL
from app.security import csrf_token, current_user

TEMPLATE_DIR = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATE_DIR))
templates.env.autoescape = True  # every template is autoescaped, not only *.html


def _pretty_json(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True, default=str)


def _humanize(value: Any) -> str:
    return str(value).replace("_", " ")


def _compact_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str, ensure_ascii=False)


templates.env.filters["pretty_json"] = _pretty_json
templates.env.filters["compact_json"] = _compact_json
templates.env.filters["humanize"] = _humanize


def is_htmx(request: Request) -> bool:
    """True when the request was issued by HTMX."""
    return request.headers.get("hx-request") == "true"


def render(request: Request, name: str, status_code: int = 200, **ctx: Any) -> HTMLResponse:
    """Render a template with the common context (user, CSRF token, settings, version)."""
    user = getattr(request.state, "user", None) or current_user(request)
    s = get_settings()
    ctx.update(
        request=request,
        user=user,
        csrf=csrf_token(request),
        demo_mode=s.demo_mode,
        llm_configured=s.llm_configured,
        version=VERSION,
        role_labels=ROLE_LABEL,
        active=ctx.get("active", ""),
        flashes=pop_flashes(request),
    )
    return templates.TemplateResponse(request, name, ctx, status_code=status_code)


def flash(request: Request, message: str, kind: str = "ok") -> None:
    """Queue a one-time message for the next rendered page."""
    request.session.setdefault("flash", [])
    request.session["flash"] = [*request.session["flash"], {"kind": kind, "message": message}][-3:]


def pop_flashes(request: Request) -> list[dict[str, str]]:
    return request.session.pop("flash", []) or []
