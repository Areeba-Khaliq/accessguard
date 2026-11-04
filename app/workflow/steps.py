"""Step implementations. Every step is idempotent: re-running it after a crash changes nothing twice.

* snapshot   – record source counts and an ``input_hash`` of the systems of record (read-only).
* detect     – run R1–R10; findings use INSERT OR IGNORE on UNIQUE(run_id, fingerprint).
* enrich:N   – explanation + ticket for finding N (checks ``explanations`` first; no duplicate calls).
* propose:N  – proposal for finding N (UNIQUE finding_id and idempotency key).
* summarize  – executive summary (checks the run row first).
* execute:N  – Executor acts on approved proposal N (executor enforces replay protection).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from typing import Any

from app import audit
from app.agent import enrich
from app.agent.llm import LLMClient
from app.audit import canonical_json
from app.config import Settings
from app.db import open_source_ro, tx
from app.detection import run_all_rules
from app.detection.rules import load_snapshot
from app.executor import ExecutorRefused, execute_proposal

SOURCE_TABLES = ("employees", "applications", "accounts", "role_baselines", "sod_rules")


@dataclass
class StepContext:
    conn: sqlite3.Connection
    settings: Settings
    llm: LLMClient | None
    run: dict[str, Any]


def source_input_hash(src: sqlite3.Connection) -> tuple[str, dict[str, int]]:
    """SHA-256 over every source table in a canonical order, plus row counts."""
    h = hashlib.sha256()
    counts: dict[str, int] = {}
    for table in SOURCE_TABLES:
        rows = [dict(r) for r in src.execute(f"SELECT * FROM {table} ORDER BY 1, 2, 3")]  # noqa: S608 - fixed names
        counts[table] = len(rows)
        h.update(table.encode())
        h.update(canonical_json(rows).encode())
    return h.hexdigest(), counts


def step_snapshot(ctx: StepContext, item: str) -> dict[str, Any]:
    src = open_source_ro(ctx.settings)
    try:
        input_hash, counts = source_input_hash(src)
        active = src.execute("SELECT COUNT(*) FROM accounts WHERE status = 'active'").fetchone()[0]
    finally:
        src.close()
    with tx(ctx.conn):
        ctx.conn.execute("UPDATE review_runs SET input_hash = ? WHERE id = ?", (input_hash, ctx.run["id"]))
        audit.append(ctx.conn, "agent", "agent", "snapshot_taken", "run", ctx.run["id"],
                     {"input_hash": input_hash, "counts": counts, "active_accounts": active})
    return {"input_hash": input_hash, "counts": counts, "active_accounts": active}


def step_detect(ctx: StepContext, item: str) -> dict[str, Any]:
    src = open_source_ro(ctx.settings)
    try:
        result = run_all_rules(load_snapshot(src))
    finally:
        src.close()
    run_id = ctx.run["id"]
    with tx(ctx.conn):
        for f in result.findings:
            ctx.conn.execute(
                "INSERT OR IGNORE INTO findings(run_id, rule_id, account_id, employee_id, app_key, severity, score,"
                " title, evidence_json, fingerprint) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (run_id, f.rule_id, f.account_id, f.employee_id, f.app_key, f.severity, f.score, f.title,
                 json.dumps(f.evidence, default=str), f.fingerprint))
        for a in result.accepted_risks:
            ctx.conn.execute(
                "INSERT OR IGNORE INTO accepted_risks(run_id, rule_id, account_id, app_key, title, exception_until,"
                " exception_reason, fingerprint) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (run_id, a.rule_id, a.account_id, a.app_key, a.title, a.exception_until, a.exception_reason,
                 a.fingerprint))
        by_sev: dict[str, int] = {}
        for f in result.findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        summary = {"accounts_reviewed": result.accounts_reviewed, "employees": result.employees,
                   "accepted_risks": len(result.accepted_risks)}
        ctx.conn.execute("UPDATE review_runs SET summary_json = ? WHERE id = ?", (json.dumps(summary), run_id))
        audit.append(ctx.conn, "agent", "agent", "findings_detected", "run", run_id,
                     {"findings": len(result.findings), "by_severity": by_sev,
                      "accepted_risks": len(result.accepted_risks), "accounts_reviewed": result.accounts_reviewed})
    return {"findings": len(result.findings), "accepted_risks": len(result.accepted_risks)}


def step_enrich(ctx: StepContext, item: str) -> dict[str, Any]:
    return enrich.enrich_finding(ctx.conn, int(item), ctx.settings, ctx.llm, bool(ctx.run["llm_allowed"]))


def idempotency_key(run_id: int, fingerprint: str, action: str) -> str:
    return hashlib.sha256(f"{run_id}|{fingerprint}|{action}".encode()).hexdigest()


def step_propose(ctx: StepContext, item: str) -> dict[str, Any]:
    fid = int(item)
    f = dict(ctx.conn.execute("SELECT * FROM findings WHERE id = ?", (fid,)).fetchone())
    evidence = json.loads(f["evidence_json"])
    action, requires, rationale = enrich.finding_action(f, evidence)
    key = idempotency_key(f["run_id"], f["fingerprint"], action)
    with tx(ctx.conn):
        cur = ctx.conn.execute(
            "INSERT OR IGNORE INTO proposals(finding_id, action, target_account_id, rationale, status, created_by,"
            " requires_role, idempotency_key) VALUES (?, ?, ?, ?, 'proposed', 'agent', ?, ?)",
            (fid, action, f["account_id"], rationale, requires, key))
        if cur.rowcount:
            audit.append(ctx.conn, "agent", "agent", "proposal_created", "proposal", cur.lastrowid,
                         {"finding_id": fid, "action": action, "requires_role": requires,
                          "target_account_id": f["account_id"]})
    return {"action": action, "requires_role": requires}


def step_summarize(ctx: StepContext, item: str) -> dict[str, Any]:
    return enrich.executive_summary(ctx.conn, ctx.run["id"], ctx.settings, ctx.llm, bool(ctx.run["llm_allowed"]))


def step_execute(ctx: StepContext, item: str) -> dict[str, Any]:
    try:
        return execute_proposal(int(item), ctx.settings, app_conn=ctx.conn)
    except ExecutorRefused as exc:
        # A refusal is a final, audited outcome (not a transient error), so the step completes.
        return {"status": "refused", "reason": exc.reason}


STEPS = {
    "snapshot": step_snapshot,
    "detect": step_detect,
    "enrich": step_enrich,
    "propose": step_propose,
    "summarize": step_summarize,
    "execute": step_execute,
}
