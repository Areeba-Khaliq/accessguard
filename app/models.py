"""Schema (DDL) for both databases plus the enums shared across the code base.

``source.db`` simulates the company's systems of record. ``app.db`` holds AccessGuard's own state.
Plain ``sqlite3`` DDL is used instead of an ORM so that read-only URI connections, triggers and
explicit write transactions stay simple and visible.
"""
from __future__ import annotations

from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


class Action(StrEnum):
    """The only remediation actions a proposal may carry."""

    REVOKE_ACCESS = "revoke_access"
    DOWNGRADE_TO_READ = "downgrade_to_read"
    ENFORCE_MFA = "enforce_mfa"
    CONVERT_TO_NAMED_ACCOUNT = "convert_to_named_account"
    MANUAL_REVIEW = "manual_review"


class Role(StrEnum):
    VIEWER = "viewer"
    REVIEWER = "reviewer"
    SECURITY_ADMIN = "security_admin"


ROLE_RANK = {"viewer": 0, "reviewer": 1, "security_admin": 2}
ROLE_LABEL = {"viewer": "Viewer / Auditor", "reviewer": "Security Reviewer", "security_admin": "Security Admin"}

PRIVILEGE_RANK = {"read": 1, "write": 2, "admin": 3}

# The read-only role in each simulated application (target of "downgrade_to_read").
READ_ROLE = {"github": "member", "aws": "read_only", "netsuite": "viewer", "salesforce": "viewer",
             "okta": "user", "slack": "member"}

SOURCE_DDL = """
CREATE TABLE IF NOT EXISTS employees (
    employee_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    department TEXT NOT NULL,
    previous_department TEXT,
    transfer_date TEXT,
    title TEXT NOT NULL,
    manager_id TEXT,
    employment_type TEXT NOT NULL CHECK (employment_type IN ('employee','contractor')),
    status TEXT NOT NULL CHECK (status IN ('active','terminated','on_leave')),
    start_date TEXT NOT NULL,
    end_date TEXT
);
CREATE TABLE IF NOT EXISTS applications (
    app_key TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    criticality TEXT NOT NULL CHECK (criticality IN ('high','medium','low'))
);
CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY,
    app_key TEXT NOT NULL REFERENCES applications(app_key),
    username TEXT NOT NULL,
    employee_id TEXT,
    account_type TEXT NOT NULL CHECK (account_type IN ('personal','shared','service','break_glass')),
    role TEXT NOT NULL,
    privilege_level TEXT NOT NULL CHECK (privilege_level IN ('admin','write','read')),
    mfa_enabled INTEGER NOT NULL,
    last_login TEXT,
    granted_at TEXT NOT NULL,
    granted_by TEXT NOT NULL,
    justification TEXT NOT NULL DEFAULT '',
    exception_until TEXT,
    exception_reason TEXT,
    status TEXT NOT NULL CHECK (status IN ('active','revoked'))
);
CREATE TABLE IF NOT EXISTS role_baselines (
    department TEXT NOT NULL,
    title_pattern TEXT NOT NULL,
    app_key TEXT NOT NULL,
    max_privilege TEXT NOT NULL CHECK (max_privilege IN ('admin','write','read'))
);
CREATE TABLE IF NOT EXISTS sod_rules (
    rule_id TEXT PRIMARY KEY,
    app_a TEXT NOT NULL,
    role_a TEXT NOT NULL,
    app_b TEXT NOT NULL,
    role_b TEXT NOT NULL,
    description TEXT NOT NULL
);
"""

APP_DDL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('viewer','reviewer','security_admin'))
);
CREATE TABLE IF NOT EXISTS review_runs (
    id INTEGER PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('pending','running','awaiting_review','completed','failed')),
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    finished_at TEXT,
    input_hash TEXT,
    summary_json TEXT,
    executive_summary TEXT,
    executive_summary_source TEXT,
    llm_allowed INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS run_steps (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES review_runs(id),
    step_name TEXT NOT NULL,
    item_key TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('pending','in_progress','done','failed')),
    attempts INTEGER NOT NULL DEFAULT 0,
    result_json TEXT,
    error TEXT,
    started_at TEXT,
    finished_at TEXT,
    UNIQUE (run_id, step_name, item_key)
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES review_runs(id),
    rule_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    employee_id TEXT,
    app_key TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low')),
    score INTEGER NOT NULL,
    title TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    UNIQUE (run_id, fingerprint)
);
CREATE TABLE IF NOT EXISTS accepted_risks (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES review_runs(id),
    rule_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    app_key TEXT NOT NULL,
    title TEXT NOT NULL,
    exception_until TEXT NOT NULL,
    exception_reason TEXT,
    fingerprint TEXT NOT NULL,
    UNIQUE (run_id, fingerprint)
);
CREATE TABLE IF NOT EXISTS explanations (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL UNIQUE REFERENCES findings(id),
    summary TEXT NOT NULL,
    business_risk TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    ticket_title TEXT NOT NULL,
    ticket_body TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('llm','template')),
    model TEXT,
    rejected_reason TEXT,
    cached_from INTEGER
);
CREATE TABLE IF NOT EXISTS proposals (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL UNIQUE REFERENCES findings(id),
    action TEXT NOT NULL CHECK (action IN
        ('revoke_access','downgrade_to_read','enforce_mfa','convert_to_named_account','manual_review')),
    target_account_id TEXT NOT NULL,
    rationale TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('proposed','approved','rejected','executed','failed','blocked')),
    created_by TEXT NOT NULL DEFAULT 'agent',
    requires_role TEXT NOT NULL CHECK (requires_role IN ('reviewer','security_admin')),
    decided_by TEXT,
    decided_at TEXT,
    decision_note TEXT,
    executed_at TEXT,
    execution_result TEXT,
    idempotency_key TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS executions (
    idempotency_key TEXT PRIMARY KEY,
    proposal_id INTEGER NOT NULL,
    executed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('agent','human','executor','system')),
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    details_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TABLE IF NOT EXISTS llm_calls (
    id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    task TEXT NOT NULL,
    model TEXT,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL CHECK (status IN ('ok','error','rejected')),
    fingerprint TEXT,
    run_id INTEGER,
    error TEXT
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_steps_status ON run_steps(status, id);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
CREATE INDEX IF NOT EXISTS idx_llm_calls_run ON llm_calls(run_id, task);
CREATE INDEX IF NOT EXISTS idx_audit_entity ON audit_log(entity_type, entity_id);
"""
