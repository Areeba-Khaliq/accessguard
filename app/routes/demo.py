"""Demo controls (only when DEMO_MODE=1, Security Admin only): reset data, arm the crash hook."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from app import audit
from app.config import get_settings
from app.db import app_db, set_setting
from app.security import User, require_role
from app.seed import reset_demo
from app.web import flash
from app.workflow.engine import CRASH_SETTING, start_run

router = APIRouter()


def _demo_only() -> None:
    if not get_settings().demo_mode:
        raise HTTPException(404, "Demo controls are disabled (DEMO_MODE=0).")


@router.post("/demo/reset", dependencies=[Depends(_demo_only)])
def demo_reset(request: Request, user: User = Depends(require_role("security_admin"))) -> Response:
    counts = reset_demo(actor=user.username)
    flash(request, f"Demo data reset: {counts['employees']} employees, {counts['accounts']} accounts, "
                   f"{counts['planted_scenarios']} planted scenarios. Audit log restarted.")
    return RedirectResponse("/", status_code=303)


@router.post("/demo/crash-after", dependencies=[Depends(_demo_only)])
def demo_crash_after(request: Request, n: int = 3, start: str = Form("0"),
                     user: User = Depends(require_role("security_admin"))) -> Response:
    if not 1 <= n <= 50:
        raise HTTPException(400, "n must be between 1 and 50")
    with app_db() as conn:
        set_setting(conn, CRASH_SETTING, str(n))
        audit.append(conn, user.username, "human", "crash_hook_armed", "setting", CRASH_SETTING, {"n": n})
    if start == "1":
        run_id = start_run(user.username)
        flash(request, f"Crash hook armed: the process will exit (code 137) after {n} findings are explained, "
                       "then systemd restarts it and the run resumes.", "warn")
        return RedirectResponse(f"/runs/{run_id}", status_code=303)
    flash(request, f"Crash hook armed for the next run (after {n} explained findings).", "warn")
    return RedirectResponse("/", status_code=303)
