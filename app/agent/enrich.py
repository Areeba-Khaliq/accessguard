"""Agent tasks: explain a finding (+ draft ticket), executive summary, and Ask AccessGuard.

Cost rules: one model call per finding (explanation and ticket come back in one JSON reply), plus at
most one repair retry for malformed output; results are cached by finding fingerprint across runs;
``MAX_LLM_CALLS_PER_RUN`` and ``MAX_RUNS_PER_HOUR`` cap spend, after which templates are used.
"""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from app import audit
from app.agent import fallback, prompts
from app.agent.guardrails import (
    FormatRejection,
    GuardrailRejection,
    SecurityRejection,
    validate_enrich,
    validate_summary,
)
from app.agent.guardrails import validate_ask as _validate_ask
from app.agent.llm import LLMClient, LLMError, LLMResponse
from app.config import Settings
from app.db import tx, utcnow
from app.detection import propose_action
from app.detection.rules import RULES


@dataclass
class CallOutcome:
    """Result of one model task, including every call made (for the llm_calls log)."""

    value: Any = None
    calls: list[dict[str, Any]] = field(default_factory=list)
    rejection: GuardrailRejection | None = None
    error: str | None = None
    budget_exhausted: bool = False


def llm_calls_used(conn: sqlite3.Connection, run_id: int | None) -> int:
    """Number of model calls already logged for a run."""
    if run_id is None:
        return 0
    return conn.execute("SELECT COUNT(*) FROM llm_calls WHERE run_id = ?", (run_id,)).fetchone()[0]


def _budget_left(conn: sqlite3.Connection, run_id: int | None, settings: Settings) -> int:
    if run_id is None:
        return 2
    return max(0, settings.max_llm_calls_per_run - llm_calls_used(conn, run_id))


def note_budget_exhausted(conn: sqlite3.Connection, run_id: int, reason: str) -> None:
    """Audit ``system:llm_budget_exhausted`` once per run."""
    seen = conn.execute("SELECT 1 FROM audit_log WHERE action = 'llm_budget_exhausted' AND entity_type = 'run' "
                        "AND entity_id = ?", (str(run_id),)).fetchone()
    if not seen:
        audit.append(conn, "system", "system", "llm_budget_exhausted", "run", run_id, {"reason": reason})


def call_model(
    llm: LLMClient,
    task: str,
    prompt: str,
    untrusted: str,
    validator: Callable[[str, str], Any],
    budget: int,
    max_tokens: int = 900,
) -> CallOutcome:
    """One call, plus one repair retry for malformed output. Security rejections are never retried."""
    out = CallOutcome()
    attempt_prompt = prompt
    for attempt in range(2):
        if budget <= 0:
            out.budget_exhausted = True
            return out
        budget -= 1
        name = task if attempt == 0 else f"{task}_repair"
        try:
            resp: LLMResponse = llm.complete(prompts.SYSTEM_PROMPT, attempt_prompt, max_tokens=max_tokens)
        except LLMError as exc:
            out.calls.append({"task": name, "resp": None, "status": "error", "error": str(exc)})
            out.error = str(exc)
            return out
        try:
            out.value = validator(resp.text, untrusted)
        except SecurityRejection as exc:
            out.calls.append({"task": name, "resp": resp, "status": "rejected", "error": exc.reason})
            out.rejection = exc
            return out
        except FormatRejection as exc:
            out.calls.append({"task": name, "resp": resp, "status": "rejected", "error": exc.reason})
            out.rejection = exc
            attempt_prompt = prompts.repair_prompt(prompt, exc.reason)
            continue
        out.calls.append({"task": name, "resp": resp, "status": "ok", "error": None})
        out.rejection = None
        return out
    return out


def log_calls(conn: sqlite3.Connection, calls: list[dict[str, Any]], run_id: int | None,
              fingerprint: str | None) -> None:
    """Insert one ``llm_calls`` row per call (caller provides the transaction)."""
    for c in calls:
        resp: LLMResponse | None = c["resp"]
        conn.execute(
            "INSERT INTO llm_calls(ts, task, model, latency_ms, prompt_tokens, completion_tokens, status,"
            " fingerprint, run_id, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (utcnow(), c["task"], resp.model if resp else None, resp.latency_ms if resp else 0,
             resp.prompt_tokens if resp else 0, resp.completion_tokens if resp else 0, c["status"], fingerprint,
             run_id, (c["error"] or "")[:300] or None),
        )


def finding_action(finding: dict[str, Any], evidence: dict[str, Any]) -> tuple[str, str, str]:
    """Recompute the deterministic action for a stored finding."""
    return propose_action(finding["rule_id"], {"account_type": evidence.get("account_type")},
                          evidence.get("app_criticality", "medium"), finding["severity"])


def enrich_finding(conn: sqlite3.Connection, finding_id: int, settings: Settings,
                   llm: LLMClient | None, llm_allowed: bool = True) -> dict[str, Any]:
    """Explain one finding and draft its ticket. Idempotent: never calls the model twice for a finding."""
    existing = conn.execute("SELECT source, model FROM explanations WHERE finding_id = ?", (finding_id,)).fetchone()
    if existing:
        return {"source": existing["source"], "reused": "already_explained"}
    f = dict(conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone())
    evidence = json.loads(f["evidence_json"])
    action, _, _ = finding_action(f, evidence)

    cached = conn.execute(
        "SELECT e.* FROM explanations e JOIN findings f ON f.id = e.finding_id WHERE f.fingerprint = ? "
        "AND e.source = 'llm' AND e.finding_id != ? ORDER BY e.id DESC LIMIT 1", (f["fingerprint"], finding_id),
    ).fetchone()
    if cached:
        with tx(conn):
            conn.execute(
                "INSERT INTO explanations(finding_id, summary, business_risk, recommended_action, ticket_title,"
                " ticket_body, source, model, cached_from) VALUES (?, ?, ?, ?, ?, ?, 'llm', ?, ?)",
                (finding_id, cached["summary"], cached["business_risk"], cached["recommended_action"],
                 cached["ticket_title"], cached["ticket_body"], cached["model"], cached["finding_id"]))
            audit.append(conn, "agent", "agent", "finding_explained", "finding", finding_id,
                         {"source": "llm", "cached_from_finding": cached["finding_id"], "model": cached["model"]})
        return {"source": "llm", "reused": "fingerprint_cache"}

    template = fallback.explain_template(f, evidence, action)
    outcome = CallOutcome()
    reason: str | None = None
    if llm is not None and llm_allowed:
        prompt, untrusted = prompts.finding_prompt(f, evidence, action)
        outcome = call_model(llm, "explain", prompt, untrusted, validate_enrich,
                             _budget_left(conn, f["run_id"], settings))
    elif llm is not None and not llm_allowed:
        outcome.budget_exhausted = True

    with tx(conn):
        log_calls(conn, outcome.calls, f["run_id"], f["fingerprint"])
        if outcome.value is not None:
            v = outcome.value
            model = outcome.calls[-1]["resp"].model
            conn.execute(
                "INSERT INTO explanations(finding_id, summary, business_risk, recommended_action, ticket_title,"
                " ticket_body, source, model) VALUES (?, ?, ?, ?, ?, ?, 'llm', ?)",
                (finding_id, v.summary, v.business_risk, v.recommended_action, v.ticket_title, v.ticket_body, model))
            source = "llm"
        else:
            if outcome.rejection:
                reason = f"model output rejected: {outcome.rejection.reason}"
                audit.append(conn, "agent", "agent", "llm_output_rejected", "finding", finding_id,
                             {"reason": outcome.rejection.reason, "task": "explain",
                              "kind": "security" if isinstance(outcome.rejection, SecurityRejection)
                              else "format"})
            elif outcome.error:
                reason = f"model unavailable: {outcome.error}"
            elif outcome.budget_exhausted:
                reason = "LLM budget exhausted"
                note_budget_exhausted(conn, f["run_id"], "MAX_LLM_CALLS_PER_RUN reached" if llm_allowed
                                      else "MAX_RUNS_PER_HOUR reached")
            t = template
            conn.execute(
                "INSERT INTO explanations(finding_id, summary, business_risk, recommended_action, ticket_title,"
                " ticket_body, source, model, rejected_reason) VALUES (?, ?, ?, ?, ?, ?, 'template', NULL, ?)",
                (finding_id, t["summary"], t["business_risk"], t["recommended_action"], t["ticket_title"],
                 t["ticket_body"], reason))
            source = "template"
        audit.append(conn, "agent", "agent", "finding_explained", "finding", finding_id,
                     {"source": source, "model_calls": len(outcome.calls), "fallback_reason": reason})
    return {"source": source, "calls": len(outcome.calls), "fallback_reason": reason}


def run_stats(conn: sqlite3.Connection, run_id: int) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Counts used by the executive summary (and the summary page)."""
    rows = [dict(r) for r in conn.execute(
        "SELECT f.id, f.rule_id, f.app_key, f.severity, f.score, f.title, p.requires_role, p.action "
        "FROM findings f LEFT JOIN proposals p ON p.finding_id = f.id WHERE f.run_id = ? "
        "ORDER BY f.score DESC, f.id", (run_id,))]
    run = conn.execute("SELECT summary_json FROM review_runs WHERE id = ?", (run_id,)).fetchone()
    base = json.loads(run["summary_json"] or "{}") if run else {}
    by_sev = {s: 0 for s in ("critical", "high", "medium", "low")}
    by_app: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for r in rows:
        by_sev[r["severity"]] += 1
        by_app[r["app_key"]] = by_app.get(r["app_key"], 0) + 1
        by_rule[r["rule_id"]] = by_rule.get(r["rule_id"], 0) + 1
    stats = {
        "accounts_reviewed": base.get("accounts_reviewed", 0),
        "findings": len(rows),
        "by_severity": by_sev,
        "by_app": by_app,
        "by_rule": {f"{k} {RULES[k][0]}": v for k, v in sorted(by_rule.items())},
        "accepted_risks": base.get("accepted_risks", 0),
        "needs_security_admin": sum(1 for r in rows if r["requires_role"] == "security_admin"),
    }
    top = [{"id": r["id"], "severity": r["severity"], "title": r["title"], "action": r["action"]} for r in rows[:8]]
    return stats, top


def executive_summary(conn: sqlite3.Connection, run_id: int, settings: Settings, llm: LLMClient | None,
                      llm_allowed: bool = True) -> dict[str, Any]:
    """Write the run's executive summary (model, or template fallback). Idempotent."""
    run = conn.execute("SELECT executive_summary, executive_summary_source FROM review_runs WHERE id = ?",
                       (run_id,)).fetchone()
    if run and run["executive_summary"]:
        return {"source": run["executive_summary_source"], "reused": True}
    stats, top = run_stats(conn, run_id)
    text = fallback.summary_template(stats, top)
    outcome = CallOutcome()
    if llm is not None and llm_allowed:
        prompt, untrusted = prompts.summary_prompt(stats, top)
        outcome = call_model(llm, "summary", prompt, untrusted, validate_summary,
                             _budget_left(conn, run_id, settings), max_tokens=900)
    source = "template"
    with tx(conn):
        log_calls(conn, outcome.calls, run_id, f"run:{run_id}:summary")
        if outcome.value is not None:
            text, source = outcome.value.executive_summary, "llm"
        elif outcome.rejection:
            audit.append(conn, "agent", "agent", "llm_output_rejected", "run", run_id,
                         {"reason": outcome.rejection.reason, "task": "summary"})
        elif outcome.budget_exhausted:
            note_budget_exhausted(conn, run_id, "MAX_LLM_CALLS_PER_RUN reached")
        conn.execute("UPDATE review_runs SET executive_summary = ?, executive_summary_source = ?, "
                     "summary_json = ? WHERE id = ?",
                     (text, source, json.dumps({**stats, "top": top}), run_id))
        audit.append(conn, "agent", "agent", "summary_written", "run", run_id, {"source": source})
    return {"source": source}


def ask(conn: sqlite3.Connection, question: str, settings: Settings, llm: LLMClient | None,
        user: str) -> dict[str, Any]:
    """Answer a question using only the latest run's findings (no tools, no DB access for the model)."""
    run = conn.execute("SELECT id FROM review_runs WHERE status IN ('awaiting_review','completed') "
                       "ORDER BY id DESC LIMIT 1").fetchone()
    if not run:
        return {"answer": "No completed review yet. Start an access review first.", "cited": [],
                "source": "template", "rejected_reason": None, "run_id": None}
    rows = conn.execute(
        "SELECT f.*, p.status AS proposal_status, p.action FROM findings f LEFT JOIN proposals p "
        "ON p.finding_id = f.id WHERE f.run_id = ? ORDER BY f.score DESC", (run["id"],)).fetchall()
    findings = []
    for r in rows:
        ev = json.loads(r["evidence_json"])
        findings.append({
            "id": r["id"], "rule": r["rule_id"], "rule_name": RULES[r["rule_id"]][0], "severity": r["severity"],
            "score": r["score"], "title": r["title"], "app": ev.get("application"),
            "employee": ev.get("employee_name"), "role": ev.get("role"), "hr_status": ev.get("hr_status"),
            "last_login": ev.get("last_login"), "mfa_enabled": ev.get("mfa_enabled"),
            "proposed_action": r["action"], "proposal_status": r["proposal_status"],
        })
    answer, cited = fallback.ask_fallback(question, findings)
    source, reason = "template", None
    outcome = CallOutcome()
    if llm is not None:
        prompt, untrusted = prompts.ask_prompt(question, findings)
        ids = {f["id"] for f in findings}
        outcome = call_model(llm, "ask", prompt, untrusted, lambda raw, inp: _validate_ask(raw, inp, ids), 2,
                             max_tokens=700)
        if outcome.value is not None:
            answer, cited, source = outcome.value.answer, outcome.value.cited_finding_ids, "llm"
        elif outcome.rejection:
            reason = outcome.rejection.reason
        elif outcome.error:
            reason = outcome.error
    with tx(conn):
        log_calls(conn, outcome.calls, None, f"ask:{run['id']}")
        if outcome.rejection:
            audit.append(conn, "agent", "agent", "llm_output_rejected", "ask", run["id"],
                         {"reason": outcome.rejection.reason, "task": "ask"})
        audit.append(conn, user, "human", "asked_question", "run", run["id"],
                     {"question": question[:300], "source": source, "cited": cited[:20]})
    return {"answer": answer, "cited": cited, "source": source, "rejected_reason": reason, "run_id": run["id"]}
