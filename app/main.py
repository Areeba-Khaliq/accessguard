"""FastAPI application factory."""
from __future__ import annotations

from fastapi import FastAPI

from app.config import VERSION

app = FastAPI(title="AccessGuard", version=VERSION)


@app.get("/health")
def health() -> dict:
    """Liveness probe."""
    return {"status": "ok", "version": VERSION}
