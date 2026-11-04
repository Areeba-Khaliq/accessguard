"""FastAPI application factory. One process: web UI, JSON API, background workflow worker, executor."""
from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from app.config import VERSION, Settings, get_settings
from app.security import CSRFError, Forbidden, NotAuthenticated, csrf_protect
from app.seed import ensure_seeded
from app.web import is_htmx, render

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)
# FastAPI's /docs page loads Swagger UI from a CDN, so it gets a slightly wider policy.
DOCS_CSP = (
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
    "frame-ancestors 'none'"
)


def _wants_json(request: Request) -> bool:
    return request.url.path.startswith("/api/") or "application/json" in request.headers.get("accept", "")


def create_app(settings: Settings | None = None, start_worker: bool = True) -> FastAPI:
    """Build the application. ``start_worker=False`` is used by tests that drive the engine directly."""
    s = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        ensure_seeded(s)
        worker = None
        if start_worker:
            from app.workflow.engine import Worker

            worker = Worker(s)
            worker.start()
        app.state.worker = worker
        try:
            yield
        finally:
            if worker:
                worker.stop()

    app = FastAPI(title="AccessGuard", version=VERSION, lifespan=lifespan, dependencies=[Depends(csrf_protect)],
                  description="AI access-review agent. Read-only agent, human-approved executor, "
                              "hash-chained audit log. All company systems are simulated.")
    app.state.settings = s
    app.state.worker = None

    @app.middleware("http")
    async def security_headers(request: Request, call_next) -> Response:
        response = await call_next(request)
        docs = request.url.path in ("/docs", "/redoc")
        response.headers["Content-Security-Policy"] = DOCS_CSP if docs else CSP
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.url.path not in ("/health",) and not request.url.path.startswith("/static/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    app.add_middleware(
        SessionMiddleware,
        secret_key=s.session_secret(),
        session_cookie="accessguard_session",
        max_age=8 * 3600,
        same_site="lax",
        https_only=s.cookie_secure,
    )
    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")

    @app.exception_handler(NotAuthenticated)
    async def _not_auth(request: Request, exc: NotAuthenticated) -> Response:
        if _wants_json(request):
            return JSONResponse({"detail": "authentication required"}, status_code=401)
        if is_htmx(request):
            return Response(status_code=204, headers={"HX-Redirect": "/login"})
        return RedirectResponse(f"/login?next={request.url.path}", status_code=303)

    @app.exception_handler(Forbidden)
    async def _forbidden(request: Request, exc: Forbidden) -> Response:
        if _wants_json(request):
            return JSONResponse({"detail": exc.reason}, status_code=403)
        return render(request, "error.html", status_code=403, title="Not allowed", message=exc.reason,
                      note="This attempt was recorded in the audit log as human:forbidden_attempt.")

    @app.exception_handler(CSRFError)
    async def _csrf(request: Request, exc: CSRFError) -> Response:
        if _wants_json(request):
            return JSONResponse({"detail": "invalid CSRF token"}, status_code=403)
        return render(request, "error.html", status_code=403, title="Request rejected",
                      message="The form's security token was missing or invalid. Reload the page and try again.",
                      note="This attempt was recorded in the audit log.")

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException) -> Response:
        if _wants_json(request):
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)
        titles = {404: "Not found", 405: "Method not allowed", 429: "Too many requests"}
        return render(request, "error.html", status_code=exc.status_code,
                      title=titles.get(exc.status_code, "Error"), message=str(exc.detail))

    from app.routes import (
        api,
        approvals,
        ask,
        audit_routes,
        auth,
        containment,
        dashboard,
        demo,
        findings,
        runs,
    )

    for module in (auth, dashboard, runs, findings, approvals, audit_routes, containment, ask, demo, api):
        app.include_router(module.router)
    return app


app = create_app()
