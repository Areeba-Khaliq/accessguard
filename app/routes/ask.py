"""Ask AccessGuard: questions answered only from the latest run's findings, with citations."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import Response

from app.agent.enrich import ask
from app.agent.llm import get_llm
from app.config import get_settings
from app.db import app_db
from app.security import User, client_ip, rate_limiter, require_user
from app.web import is_htmx, render

router = APIRouter()
ASK_LIMIT_PER_MINUTE = 20
EXAMPLES = [
    "Who still has AWS admin but left the company?",
    "Which privileged accounts have MFA disabled?",
    "Are there any separation-of-duties conflicts in NetSuite?",
    "Which contractors still have access?",
]


@router.get("/ask")
def ask_page(request: Request, user: User = Depends(require_user)) -> Response:
    return render(request, "ask.html", active="ask", examples=EXAMPLES, result=None, question="")


@router.post("/ask")
def ask_submit(request: Request, question: str = Form(...), user: User = Depends(require_user)) -> Response:
    question = question.strip()[:500]
    if not question:
        raise HTTPException(400, "Ask a question.")
    if not rate_limiter.allow(client_ip(request), "ask", ASK_LIMIT_PER_MINUTE):
        raise HTTPException(429, "Too many questions. Wait a minute.")
    s = get_settings()
    with app_db() as conn:
        result = ask(conn, question, s, get_llm(s), user.username)
    template = "_ask_answer.html" if is_htmx(request) else "ask.html"
    return render(request, template, active="ask", examples=EXAMPLES, result=result, question=question)
