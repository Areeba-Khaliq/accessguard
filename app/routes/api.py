"""JSON API and health endpoint."""
from __future__ import annotations

from fastapi import APIRouter, Request

from app.config import VERSION, get_settings
from app.db import app_db

router = APIRouter()


@router.get("/health")
def health(request: Request) -> dict:
    """Version, DB status, worker liveness and LLM status (never blocks on the network)."""
    s = get_settings()
    db_ok = True
    last_llm = None
    try:
        with app_db() as conn:
            conn.execute("SELECT 1 FROM audit_log LIMIT 1").fetchall()
            row = conn.execute("SELECT status, ts, model FROM llm_calls ORDER BY id DESC LIMIT 1").fetchone()
            last_llm = dict(row) if row else None
    except Exception:  # noqa: BLE001
        db_ok = False
    worker = getattr(request.app.state, "worker", None)
    return {
        "status": "ok" if db_ok else "degraded",
        "version": VERSION,
        "db_ok": db_ok,
        "worker_alive": bool(worker and worker.alive),
        "llm": {"configured": s.llm_configured, "last_call": last_llm},
        "demo_mode": s.demo_mode,
    }
