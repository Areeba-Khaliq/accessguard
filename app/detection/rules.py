"""Detection rules R1–R10: pure functions over a read-only snapshot of the systems of record.

Rules find; the LLM only explains. Each rule returns ``Candidate`` objects carrying the raw facts
(``evidence``) and the stable ``key_facts`` used to fingerprint the finding.
"""
from __future__ import annotations

import fnmatch
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date
from typing import Any

from app.models import PRIVILEGE_RANK

RULES: dict[str, tuple[str, str]] = {
    "R1": ("Orphaned access", "Active account whose owner has been terminated."),
    "R2": ("Expired contractor", "Contractor whose contract end date has passed but who still has active access."),
    "R3": ("Dormant privileged account", "Admin or write access with no login for 90+ days."),
    "R4": ("Over-privileged vs baseline", "Privilege exceeds the role baseline for the person's department/title."),
    "R5": ("Separation-of-duties violation", "One person holds both sides of a toxic role combination."),
    "R6": ("Shared privileged account", "Shared/service account with admin rights and no owner or no MFA."),
    "R7": ("Self-approval", "The same person can both request and approve in the same application."),
    "R8": ("Privileged without MFA", "Admin or write access with MFA disabled."),
    "R9": ("Orphan account", "Personal account with no matching HR record."),
    "R10": ("Transfer privilege creep", "Access from a previous department persists after a transfer."),
}
DORMANT_DAYS = 90


@dataclass
class Snapshot:
    """Everything detection needs, loaded once through the read-only connection."""

    today: date
    employees: dict[str, dict[str, Any]]
    applications: dict[str, dict[str, Any]]
    accounts: list[dict[str, Any]]
    baselines: list[dict[str, Any]]
    sod_rules: list[dict[str, Any]]

    @property
    def active_accounts(self) -> list[dict[str, Any]]:
        return [a for a in self.accounts if a["status"] == "active"]

    def app_name(self, app_key: str) -> str:
        return self.applications[app_key]["name"]

    def criticality(self, app_key: str) -> str:
        return self.applications[app_key]["criticality"]


@dataclass
class Candidate:
    """A rule hit before scoring and suppression."""

    rule_id: str
    account: dict[str, Any]
    employee: dict[str, Any] | None
    title: str
    evidence: dict[str, Any]
    key_facts: list[str]
    related_account_ids: list[str] = field(default_factory=list)


def load_snapshot(conn: sqlite3.Connection, today: date | None = None) -> Snapshot:
    """Read the systems of record (through whatever connection is given; the agent's is read-only)."""

    def rows(sql: str) -> list[dict[str, Any]]:
        return [dict(r) for r in conn.execute(sql)]

    return Snapshot(
        today=today or date.today(),
        employees={e["employee_id"]: e for e in rows("SELECT * FROM employees")},
        applications={a["app_key"]: a for a in rows("SELECT * FROM applications")},
        accounts=rows("SELECT * FROM accounts ORDER BY account_id"),
        baselines=rows("SELECT * FROM role_baselines"),
        sod_rules=rows("SELECT * FROM sod_rules ORDER BY rule_id"),
    )


# ---------------------------------------------------------------- helpers


def days_between(earlier: str | None, today: date) -> int | None:
    """Whole days from an ISO date (or datetime) string to ``today``; None if missing."""
    if not earlier:
        return None
    return (today - date.fromisoformat(earlier[:10])).days


def human_days(days: int | None) -> str:
    """'3 days', '6 months', '1 year' style durations."""
    if days is None:
        return "an unknown time"
    if days < 60:
        return f"{days} day{'s' if days != 1 else ''}"
    months = round(days / 30.4)
    if months < 24:
        return f"{months} months"
    return f"{round(days / 365)} years"


def role_label(snap: Snapshot, acc: dict[str, Any]) -> str:
    """'AWS admin', 'GitHub org owner', 'NetSuite approve payment'."""
    return f"{snap.app_name(acc['app_key']).split(' (')[0]} {acc['role'].replace('_', ' ')}"


def who(acc: dict[str, Any], emp: dict[str, Any] | None) -> str:
    return emp["name"] if emp else f"'{acc['username']}'"


def baseline_for(snap: Snapshot, department: str, title: str, app_key: str) -> tuple[str, str]:
    """Most specific matching baseline row → (max_privilege, pattern). Default is read-only."""
    best: tuple[int, str, str] | None = None
    for row in snap.baselines:
        if row["department"] != department or row["app_key"] != app_key:
            continue
        if not fnmatch.fnmatchcase(title.lower(), row["title_pattern"].lower()):
            continue
        specificity = len(row["title_pattern"].replace("*", ""))
        if best is None or specificity > best[0]:
            best = (specificity, row["max_privilege"], row["title_pattern"])
    if best is None:
        return "read", "(default: read-only)"
    return best[1], best[2]


def previous_department_max(snap: Snapshot, department: str, app_key: str) -> str | None:
    """Highest privilege any role in ``department`` may hold in ``app_key``."""
    privs = [r["max_privilege"] for r in snap.baselines if r["department"] == department and r["app_key"] == app_key]
    return max(privs, key=PRIVILEGE_RANK.__getitem__) if privs else None


def base_evidence(snap: Snapshot, acc: dict[str, Any], emp: dict[str, Any] | None) -> dict[str, Any]:
    """Raw facts shown on every finding."""
    ev: dict[str, Any] = {
        "account_id": acc["account_id"],
        "application": snap.app_name(acc["app_key"]),
        "app_criticality": snap.criticality(acc["app_key"]),
        "username": acc["username"],
        "account_type": acc["account_type"],
        "role": acc["role"],
        "privilege_level": acc["privilege_level"],
        "mfa_enabled": bool(acc["mfa_enabled"]),
        "last_login": acc["last_login"],
        "days_since_login": days_between(acc["last_login"], snap.today),
        "granted_at": acc["granted_at"],
        "granted_by": acc["granted_by"],
        "justification": acc["justification"],
    }
    if emp:
        ev.update({
            "employee_id": emp["employee_id"],
            "employee_name": emp["name"],
            "employee_title": emp["title"],
            "department": emp["department"],
            "employment_type": emp["employment_type"],
            "hr_status": emp["status"],
        })
    else:
        ev["employee_id"] = acc["employee_id"]
        ev["hr_record"] = "none found"
    return ev


ROLE_PHRASES = {
    "create_vendor": "create vendors",
    "approve_payment": "approve payments",
    "expense_submit": "submit expenses",
    "expense_approve": "approve expenses",
    "org_owner": "own the GitHub organisation",
    "super_admin": "administer Okta",
}


def role_phrase(role: str) -> str:
    """Human phrase for a role in SoD headlines."""
    return ROLE_PHRASES.get(role, role.replace("_", " "))


def _emp(snap: Snapshot, acc: dict[str, Any]) -> dict[str, Any] | None:
    return snap.employees.get(acc["employee_id"]) if acc["employee_id"] else None


# ---------------------------------------------------------------- rules


def r1_orphaned_access(snap: Snapshot) -> list[Candidate]:
    """R1: active account whose employee is terminated."""
    out = []
    for acc in snap.active_accounts:
        emp = _emp(snap, acc)
        if not emp or emp["status"] != "terminated":
            continue
        days = days_between(emp["end_date"], snap.today)
        ev = base_evidence(snap, acc, emp) | {"termination_date": emp["end_date"], "days_since_termination": days}
        title = f"{emp['name']} left {human_days(days)} ago but still has {role_label(snap, acc)}"
        out.append(Candidate("R1", acc, emp, title, ev, [str(emp["end_date"]), acc["role"]]))
    return out


def r2_expired_contractor(snap: Snapshot) -> list[Candidate]:
    """R2: contractor past their end date (not yet marked terminated) with active access."""
    out = []
    for acc in snap.active_accounts:
        emp = _emp(snap, acc)
        if not emp or emp["employment_type"] != "contractor" or emp["status"] == "terminated":
            continue
        days = days_between(emp["end_date"], snap.today)
        if days is None or days <= 0:
            continue
        ev = base_evidence(snap, acc, emp) | {"contract_end_date": emp["end_date"], "days_since_contract_end": days}
        title = (f"Contractor {emp['name']}'s contract ended {human_days(days)} ago "
                 f"but still has {role_label(snap, acc)}")
        out.append(Candidate("R2", acc, emp, title, ev, [str(emp["end_date"]), acc["role"]]))
    return out


def r3_dormant_privileged(snap: Snapshot) -> list[Candidate]:
    """R3: admin/write account with no login for 90+ days (or never used)."""
    out = []
    for acc in snap.active_accounts:
        if acc["privilege_level"] not in ("admin", "write"):
            continue
        days = days_between(acc["last_login"], snap.today)
        never = days is None
        if never:
            granted = days_between(acc["granted_at"], snap.today) or 0
            if granted < DORMANT_DAYS:
                continue
        elif days < DORMANT_DAYS:
            continue
        emp = _emp(snap, acc)
        ev = base_evidence(snap, acc, emp) | {"dormant_threshold_days": DORMANT_DAYS}
        if never:
            title = f"{who(acc, emp)} has never used {role_label(snap, acc)}"
        else:
            title = f"{who(acc, emp)} has not used {role_label(snap, acc)} in {days} days"
        out.append(Candidate("R3", acc, emp, title, ev, [str(acc["last_login"]), acc["role"]]))
    return out


def _claimed_by_r10(snap: Snapshot, acc: dict[str, Any], emp: dict[str, Any]) -> bool:
    if not emp.get("previous_department") or not emp.get("transfer_date"):
        return False
    if acc["granted_at"] >= emp["transfer_date"]:
        return False
    prev_max = previous_department_max(snap, emp["previous_department"], acc["app_key"])
    return prev_max is not None and PRIVILEGE_RANK[prev_max] >= PRIVILEGE_RANK[acc["privilege_level"]]


def r4_over_privileged(snap: Snapshot) -> list[Candidate]:
    """R4: privilege exceeds the role baseline for the person's department and title."""
    out = []
    for acc in snap.active_accounts:
        emp = _emp(snap, acc)
        if acc["account_type"] != "personal" or not emp:
            continue
        allowed, pattern = baseline_for(snap, emp["department"], emp["title"], acc["app_key"])
        if PRIVILEGE_RANK[acc["privilege_level"]] <= PRIVILEGE_RANK[allowed]:
            continue
        if _claimed_by_r10(snap, acc, emp):
            continue
        ev = base_evidence(snap, acc, emp) | {"baseline_max_privilege": allowed, "baseline_title_pattern": pattern}
        title = (f"{emp['name']} ({emp['title']}) has {role_label(snap, acc)} "
                 f"({acc['privilege_level']}); the role baseline allows {allowed}")
        out.append(Candidate("R4", acc, emp, title, ev, [acc["role"], acc["privilege_level"], allowed]))
    return out


def _sod_hits(snap: Snapshot, self_approval: bool) -> list[Candidate]:
    out = []
    rule_id = "R7" if self_approval else "R5"
    by_emp: dict[str, list[dict[str, Any]]] = {}
    for acc in snap.active_accounts:
        if acc["employee_id"]:
            by_emp.setdefault(acc["employee_id"], []).append(acc)
    for sod in snap.sod_rules:
        if sod["rule_id"].startswith("SELF-") != self_approval:
            continue
        for emp_id, accs in sorted(by_emp.items()):
            emp = snap.employees.get(emp_id)
            if not emp or emp["status"] == "terminated":
                continue
            side_a = [a for a in accs if a["app_key"] == sod["app_a"] and a["role"] == sod["role_a"]]
            side_b = [a for a in accs if a["app_key"] == sod["app_b"] and a["role"] == sod["role_b"]]
            if not side_a or not side_b:
                continue
            acc, other = side_b[0], side_a[0]
            ev = base_evidence(snap, acc, emp) | {
                "sod_rule_id": sod["rule_id"],
                "sod_description": sod["description"],
                "conflicting_account_id": other["account_id"],
                "conflicting_role": f"{snap.app_name(other['app_key'])} {other['role']}",
                "conflicting_role_granted_at": other["granted_at"],
                "conflicting_role_granted_by": other["granted_by"],
                "conflicting_role_justification": other["justification"],
            }
            a_phrase, b_phrase = role_phrase(sod["role_a"]), role_phrase(sod["role_b"])
            if self_approval:
                title = (f"{emp['name']} can both {a_phrase} and {b_phrase} in "
                         f"{snap.app_name(acc['app_key'])} (self-approval)")
            else:
                title = f"{emp['name']} can both {a_phrase} and {b_phrase} (separation-of-duties conflict)"
            keys = [sod["rule_id"], *sorted([acc["account_id"], other["account_id"]])]
            out.append(Candidate(rule_id, acc, emp, title, ev, keys, [other["account_id"]]))
    return out


def r5_separation_of_duties(snap: Snapshot) -> list[Candidate]:
    """R5: one person holds both sides of a toxic combination (rules not prefixed ``SELF-``)."""
    return _sod_hits(snap, self_approval=False)


def r7_self_approval(snap: Snapshot) -> list[Candidate]:
    """R7: same person is both requester and approver in one app (``SELF-`` rules)."""
    return _sod_hits(snap, self_approval=True)


def r6_shared_privileged(snap: Snapshot) -> list[Candidate]:
    """R6: shared/service account with admin rights and no owner or no MFA."""
    out = []
    for acc in snap.active_accounts:
        if acc["account_type"] not in ("shared", "service") or acc["privilege_level"] != "admin":
            continue
        emp = _emp(snap, acc)
        no_owner = emp is None
        no_mfa = not acc["mfa_enabled"]
        if not (no_owner or no_mfa):
            continue
        problems = " and ".join(p for p, on in (("no owner", no_owner), ("no MFA", no_mfa)) if on)
        ev = base_evidence(snap, acc, emp) | {"has_owner": not no_owner}
        title = f"{acc['account_type'].capitalize()} {role_label(snap, acc)} account '{acc['username']}' has {problems}"
        out.append(Candidate("R6", acc, emp, title, ev, [acc["role"], str(no_owner), str(no_mfa)]))
    return out


def r8_privileged_without_mfa(snap: Snapshot) -> list[Candidate]:
    """R8: admin/write interactive account with MFA disabled (service accounts are non-interactive)."""
    out = []
    for acc in snap.active_accounts:
        if acc["privilege_level"] not in ("admin", "write") or acc["mfa_enabled"] or acc["account_type"] == "service":
            continue
        emp = _emp(snap, acc)
        ev = base_evidence(snap, acc, emp)
        title = f"{who(acc, emp)} has {role_label(snap, acc)} with MFA disabled"
        out.append(Candidate("R8", acc, emp, title, ev, [acc["role"], "mfa_off"]))
    return out


def r9_orphan_account(snap: Snapshot) -> list[Candidate]:
    """R9: personal account with no matching employee record."""
    out = []
    for acc in snap.active_accounts:
        if acc["account_type"] != "personal":
            continue
        if acc["employee_id"] and acc["employee_id"] in snap.employees:
            continue
        ev = base_evidence(snap, acc, None)
        title = f"{role_label(snap, acc)} account '{acc['username']}' has no matching HR record"
        out.append(Candidate("R9", acc, None, title, ev, [acc["username"], acc["role"]]))
    return out


def r10_transfer_creep(snap: Snapshot) -> list[Candidate]:
    """R10: access granted for a previous department persists after the transfer date."""
    out = []
    for acc in snap.active_accounts:
        emp = _emp(snap, acc)
        if not emp or emp["status"] == "terminated" or acc["account_type"] != "personal":
            continue
        allowed, _ = baseline_for(snap, emp["department"], emp["title"], acc["app_key"])
        if PRIVILEGE_RANK[acc["privilege_level"]] <= PRIVILEGE_RANK[allowed]:
            continue
        if not _claimed_by_r10(snap, acc, emp):
            continue
        days = days_between(emp["transfer_date"], snap.today)
        ev = base_evidence(snap, acc, emp) | {
            "previous_department": emp["previous_department"],
            "transfer_date": emp["transfer_date"],
            "days_since_transfer": days,
            "current_baseline_max_privilege": allowed,
        }
        title = (f"{emp['name']} moved from {emp['previous_department']} to {emp['department']} "
                 f"{human_days(days)} ago but still has {role_label(snap, acc)}")
        out.append(Candidate("R10", acc, emp, title, ev, [str(emp["transfer_date"]), acc["role"]]))
    return out


ALL_RULES: list[Callable[[Snapshot], list[Candidate]]] = [
    r1_orphaned_access,
    r2_expired_contractor,
    r3_dormant_privileged,
    r4_over_privileged,
    r5_separation_of_duties,
    r6_shared_privileged,
    r7_self_approval,
    r8_privileged_without_mfa,
    r9_orphan_account,
    r10_transfer_creep,
]
