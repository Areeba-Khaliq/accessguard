"""Read-only queries shared by HTML pages and the JSON API."""
from __future__ import annotations

import json
import sqlite3
from typing import Any

from app import audit
from app.config import Settings
from app.detection.rules import RULES
from app.models import SEVERITY_ORDER

SORTS = {
    "score": "f.score", "severity": "f.score", "app": "f.app_key", "rule": "CAST(SUBSTR(f.rule_id, 2) AS INTEGER)",
    "status": "p.status", "title": "f.title",
}
APP_NAMES = {"github": "GitHub", "aws": "AWS", "netsuite": "NetSuite", "salesforce": "Salesforce",
             "okta": "Okta", "slack": "Slack"}


def latest_run(conn: sqlite3.Connection) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM review_runs ORDER BY id DESC LIMIT 1").fetchone()


def list_findings(conn: sqlite3.Connection, run_id: int, severity: str = "", app: str = "", rule: str = "",
                  status: str = "", sort: str = "score", direction: str = "desc") -> list[dict[str, Any]]:
    """Findings of one run with their proposal and explanation source, filtered and sorted."""
    where, args = ["f.run_id = ?"], [run_id]
    if severity in SEVERITY_ORDER:
        where.append("f.severity = ?")
        args.append(severity)
    if app in APP_NAMES:
        where.append("f.app_key = ?")
        args.append(app)
    if rule in RULES:
        where.append("f.rule_id = ?")
        args.append(rule)
    if status in ("proposed", "approved", "rejected", "executed", "failed", "blocked"):
        where.append("p.status = ?")
        args.append(status)
    order = SORTS.get(sort, "f.score")
    d = "ASC" if direction == "asc" else "DESC"
    sql = (f"SELECT f.*, p.id AS proposal_id, p.action, p.status AS proposal_status, p.requires_role, "
           f"p.decided_by, e.source AS expl_source FROM findings f LEFT JOIN proposals p ON p.finding_id = f.id "
           f"LEFT JOIN explanations e ON e.finding_id = f.id WHERE {' AND '.join(where)} "
           f"ORDER BY {order} {d}, f.id")
    return [dict(r) | {"rule_name": RULES[r["rule_id"]][0], "app_name": APP_NAMES.get(r["app_key"], r["app_key"])}
            for r in conn.execute(sql, args)]


def finding_detail(conn: sqlite3.Connection, finding_id: int) -> dict[str, Any] | None:
    f = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    if f is None:
        return None
    f = dict(f)
    ev = json.loads(f["evidence_json"])
    expl = conn.execute("SELECT * FROM explanations WHERE finding_id = ?", (finding_id,)).fetchone()
    prop = conn.execute("SELECT * FROM proposals WHERE finding_id = ?", (finding_id,)).fetchone()
    history = [dict(r) | {"details": audit.details(r)} for r in conn.execute(
        "SELECT * FROM audit_log WHERE (entity_type = 'finding' AND entity_id = ?) OR (entity_type = 'proposal' "
        "AND entity_id = ?) ORDER BY id", (str(finding_id), str(prop["id"]) if prop else "-"))]
    return {"finding": f, "evidence": ev, "explanation": dict(expl) if expl else None,
            "proposal": dict(prop) if prop else None, "rule": RULES[f["rule_id"]], "history": history,
            "app_name": APP_NAMES.get(f["app_key"], f["app_key"])}


def accepted_risks(conn: sqlite3.Connection, run_id: int) -> list[dict[str, Any]]:
    return [dict(r) | {"rule_name": RULES[r["rule_id"]][0], "app_name": APP_NAMES.get(r["app_key"], r["app_key"])}
            for r in conn.execute("SELECT * FROM accepted_risks WHERE run_id = ? ORDER BY account_id, rule_id",
                                  (run_id,))]


def pending_proposals(conn: sqlite3.Connection, run_id: int) -> list[dict[str, Any]]:
    return [dict(r) | {"rule_name": RULES[r["rule_id"]][0]} for r in conn.execute(
        "SELECT p.*, f.title, f.severity, f.score, f.rule_id, f.app_key, f.id AS finding_id FROM proposals p "
        "JOIN findings f ON f.id = p.finding_id WHERE f.run_id = ? AND p.status = 'proposed' "
        "ORDER BY f.score DESC, f.id", (run_id,))]


def dashboard_stats(conn: sqlite3.Connection, settings: Settings) -> dict[str, Any]:
    run = latest_run(conn)
    stats: dict[str, Any] = {"run": dict(run) if run else None}
    by_sev = {s: 0 for s in ("critical", "high", "medium", "low")}
    findings = accounts = pending = 0
    if run:
        for r in conn.execute("SELECT severity, COUNT(*) AS n FROM findings WHERE run_id = ? GROUP BY severity",
                              (run["id"],)):
            by_sev[r["severity"]] = r["n"]
        findings = sum(by_sev.values())
        summary = json.loads(run["summary_json"] or "{}")
        accounts = summary.get("accounts_reviewed", 0)
        pending = conn.execute("SELECT COUNT(*) FROM proposals p JOIN findings f ON f.id = p.finding_id "
                               "WHERE f.run_id = ? AND p.status = 'proposed'", (run["id"],)).fetchone()[0]
    calls = conn.execute("SELECT COUNT(*) AS n, COALESCE(SUM(prompt_tokens),0) AS pt, "
                         "COALESCE(SUM(completion_tokens),0) AS ct, COALESCE(AVG(latency_ms),0) AS lat FROM llm_calls "
                         "WHERE status != 'error'").fetchone()
    run_calls = conn.execute("SELECT COUNT(*) FROM llm_calls WHERE run_id = ?",
                             (run["id"] if run else -1,)).fetchone()[0]
    models = [r[0] for r in conn.execute("SELECT DISTINCT model FROM llm_calls WHERE model IS NOT NULL")]
    stats.update({
        "by_severity": by_sev,
        "findings": findings,
        "accounts_reviewed": accounts,
        "pending": pending,
        "executed": conn.execute("SELECT COUNT(*) FROM proposals WHERE status = 'executed'").fetchone()[0],
        "llm_calls_total": calls["n"],
        "llm_tokens": calls["pt"] + calls["ct"],
        "llm_avg_latency": int(calls["lat"]),
        "llm_calls_run": run_calls,
        "llm_budget": settings.max_llm_calls_per_run,
        "llm_models": models,
        "llm_rejected": conn.execute("SELECT COUNT(*) FROM llm_calls WHERE status = 'rejected'").fetchone()[0],
        "minutes_saved": findings * settings.minutes_per_manual_finding,
        "minutes_per_finding": settings.minutes_per_manual_finding,
        "chain": audit.verify_chain(conn),
        "runs": [dict(r) for r in conn.execute(
            "SELECT r.*, (SELECT COUNT(*) FROM findings f WHERE f.run_id = r.id) AS findings FROM review_runs r "
            "ORDER BY r.id DESC LIMIT 5")],
    })
    return stats
