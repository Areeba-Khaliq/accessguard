"""Review runs: start, run page, live progress partial."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from app.config import get_settings
from app.db import app_db
from app.security import User, require_role, require_user
from app.web import render
from app.workflow.engine import start_run
from app.workflow.views import run_view

router = APIRouter()


@router.post("/runs")
def create_run(request: Request, user: User = Depends(require_role("reviewer"))) -> Response:
    run_id = start_run(user.username)
    return RedirectResponse(f"/runs/{run_id}", status_code=303)


@router.get("/runs")
def list_runs(request: Request, user: User = Depends(require_user)) -> Response:
    with app_db() as conn:
        runs = [dict(r) for r in conn.execute(
            "SELECT r.*, (SELECT COUNT(*) FROM findings f WHERE f.run_id = r.id) AS findings "
            "FROM review_runs r ORDER BY r.id DESC LIMIT 100")]
    return render(request, "runs.html", runs=runs, active="dashboard")


def _view(run_id: int) -> dict:
    with app_db() as conn:
        view = run_view(conn, run_id, get_settings())
    if view is None:
        raise HTTPException(404, f"Review run {run_id} does not exist.")
    return view


@router.get("/runs/{run_id}")
def run_page(request: Request, run_id: int, user: User = Depends(require_user)) -> Response:
    return render(request, "run.html", v=_view(run_id), active="dashboard")


@router.get("/runs/{run_id}/progress")
def run_progress(request: Request, run_id: int, user: User = Depends(require_user)) -> Response:
    return render(request, "_run_progress.html", v=_view(run_id))
