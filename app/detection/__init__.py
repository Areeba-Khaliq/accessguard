"""Detection engine: run all rules, apply precedence and documented exceptions, score, fingerprint.

``run_all_rules`` is deterministic for a given snapshot and reference date.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from app.detection.rules import ALL_RULES, RULES, Candidate, Snapshot, days_between
from app.detection.scoring import score_finding
from app.models import Action

# If an account must be removed entirely, narrower findings on the same account are redundant.
REVOKE_RULES = {"R1", "R2", "R9"}
# R6 (convert to named account) subsumes the per-account hygiene rules on the same account.
SUBSUMED_BY_R6 = {"R3", "R4", "R8", "R10"}


@dataclass
class ScoredFinding:
    """A finding ready to persist."""

    rule_id: str
    account_id: str
    employee_id: str | None
    app_key: str
    title: str
    evidence: dict[str, Any]
    score: int
    severity: str
    fingerprint: str
    action: str
    requires_role: str
    rationale: str


@dataclass
class AcceptedRisk:
    """A rule hit suppressed by a documented, unexpired exception."""

    rule_id: str
    account_id: str
    app_key: str
    title: str
    exception_until: str
    exception_reason: str | None
    fingerprint: str


@dataclass
class DetectionResult:
    findings: list[ScoredFinding] = field(default_factory=list)
    accepted_risks: list[AcceptedRisk] = field(default_factory=list)
    accounts_reviewed: int = 0
    employees: int = 0


def fingerprint(rule_id: str, account_id: str, key_facts: list[str]) -> str:
    """Stable identity of a finding: ``sha256(rule_id|account_id|key facts)``."""
    return hashlib.sha256("|".join([rule_id, account_id, *key_facts]).encode()).hexdigest()


def apply_precedence(candidates: list[Candidate]) -> list[Candidate]:
    """Drop redundant findings on the same account (see REVOKE_RULES / SUBSUMED_BY_R6)."""
    by_account: dict[str, set[str]] = {}
    for c in candidates:
        by_account.setdefault(c.account["account_id"], set()).add(c.rule_id)
    kept = []
    for c in candidates:
        rules_here = by_account[c.account["account_id"]]
        if rules_here & REVOKE_RULES and c.rule_id not in REVOKE_RULES:
            continue
        if "R6" in rules_here and c.rule_id in SUBSUMED_BY_R6:
            continue
        kept.append(c)
    return kept


def propose_action(rule_id: str, account: dict[str, Any], criticality: str, severity: str) -> tuple[str, str, str]:
    """Deterministic rule → (action, requires_role, rationale). The LLM never chooses actions."""
    requires = "reviewer"
    if rule_id in ("R1", "R2", "R9"):
        action = Action.REVOKE_ACCESS
        why = {
            "R1": "The owner has left the company; nobody should be able to use this account.",
            "R2": "The contract has ended; access must end with it.",
            "R9": "No HR record owns this personal account; it cannot be attributed to anyone.",
        }[rule_id]
    elif rule_id == "R3":
        if criticality == "high" and account["account_type"] == "service":
            action = Action.MANUAL_REVIEW
            why = "Dormant service credential on a critical system; confirm dependencies first."
        else:
            action = Action.REVOKE_ACCESS
            why = "Unused privileged access is pure risk; it can be re-requested if needed."
    elif rule_id in ("R4", "R10"):
        action, why = Action.DOWNGRADE_TO_READ, "Reduce the account to read-only, which the role baseline allows."
    elif rule_id in ("R5", "R7"):
        action = Action.MANUAL_REVIEW
        requires = "security_admin"
        why = "Toxic role combination: a security admin must decide which side to remove."
    elif rule_id == "R6":
        action = Action.CONVERT_TO_NAMED_ACCOUNT
        why = "Retire the shared credential and issue named, MFA-protected accounts."
    elif rule_id == "R8":
        action, why = Action.ENFORCE_MFA, "Require MFA on this privileged account."
    else:  # pragma: no cover - every rule is mapped above
        raise ValueError(rule_id)
    if severity == "critical":
        requires = "security_admin"
    return str(action), requires, f"{rule_id} {RULES[rule_id][0]}: {why}"


def _score(snap: Snapshot, c: Candidate) -> dict[str, Any]:
    acc = c.account
    emp = c.employee
    days_end = None
    if c.rule_id in ("R1", "R2") and emp:
        days_end = days_between(emp["end_date"], snap.today)
    breakdown = score_finding(
        c.rule_id,
        acc["privilege_level"],
        snap.criticality(acc["app_key"]),
        mfa_enabled=bool(acc["mfa_enabled"]),
        interactive=acc["account_type"] != "service",
        days_since_login=days_between(acc["last_login"], snap.today),
        days_since_end=days_end,
        shared=acc["account_type"] in ("shared", "service"),
    )
    return breakdown.as_dict()


def run_all_rules(snap: Snapshot) -> DetectionResult:
    """Run R1–R10 over the snapshot and return scored findings plus accepted risks."""
    candidates: list[Candidate] = []
    for rule in ALL_RULES:
        candidates.extend(rule(snap))
    candidates = apply_precedence(candidates)
    result = DetectionResult(accounts_reviewed=len(snap.active_accounts), employees=len(snap.employees))
    seen: set[str] = set()
    for c in candidates:
        acc = c.account
        fp = fingerprint(c.rule_id, acc["account_id"], c.key_facts)
        if fp in seen:
            continue
        seen.add(fp)
        exc = acc.get("exception_until")
        if exc and exc > snap.today.isoformat():
            result.accepted_risks.append(AcceptedRisk(
                c.rule_id, acc["account_id"], acc["app_key"], c.title, exc, acc.get("exception_reason"), fp))
            continue
        breakdown = _score(snap, c)
        evidence = dict(c.evidence)
        evidence["rule"] = {"id": c.rule_id, "name": RULES[c.rule_id][0], "description": RULES[c.rule_id][1]}
        evidence["score_breakdown"] = breakdown
        if c.related_account_ids:
            evidence["related_account_ids"] = c.related_account_ids
        action, requires, rationale = propose_action(
            c.rule_id, acc, snap.criticality(acc["app_key"]), breakdown["severity"])
        result.findings.append(ScoredFinding(
            rule_id=c.rule_id,
            account_id=acc["account_id"],
            employee_id=c.employee["employee_id"] if c.employee else acc["employee_id"],
            app_key=acc["app_key"],
            title=c.title,
            evidence=evidence,
            score=breakdown["score"],
            severity=breakdown["severity"],
            fingerprint=fp,
            action=action,
            requires_role=requires,
            rationale=rationale,
        ))
    result.findings.sort(key=lambda f: (-f.score, f.rule_id, f.account_id))
    return result
