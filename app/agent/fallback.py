"""Deterministic template text, used when no model is configured, the budget is spent, the API fails,
or a model reply is rejected by the guardrails. The app is fully usable on templates alone."""
from __future__ import annotations

import re
from typing import Any

ACTION_TEXT = {
    "revoke_access": "Revoke the account",
    "downgrade_to_read": "Downgrade the account to read-only",
    "enforce_mfa": "Enforce MFA on the account",
    "convert_to_named_account": "Retire the shared credential and issue named accounts",
    "manual_review": "Have a Security Admin decide which conflicting role to remove",
}

RISK_TEXT = {
    "R1": "A former employee can still sign in. Offboarding gaps like this are a leading cause of data theft "
          "and sabotage, and an auditor will flag it as a failed access-removal control (SOC 2 CC6.2/CC6.3).",
    "R2": "Contractor access outlived the contract. Third parties with lingering access are hard to monitor "
          "and are a common breach path; it also fails the periodic access review control.",
    "R3": "Privileged access that nobody uses is an attractive target: compromise can go unnoticed because "
          "there is no normal activity to compare against.",
    "R4": "This person has more power than their job requires. Excess privilege widens the blast radius of a "
          "phished or misused account and breaks least-privilege requirements.",
    "R5": "One person controls both sides of a sensitive process, so fraud (for example paying a fictitious "
          "vendor) needs no collusion. This is a classic segregation-of-duties audit finding.",
    "R6": "A shared privileged credential cannot be tied to a person, so actions are not attributable and the "
          "credential tends to leak. Without MFA a single password unlocks admin access.",
    "R7": "The same person can raise and approve their own requests, so the approval step provides no "
          "control. Auditors treat self-approval as a control failure.",
    "R8": "Privileged access protected only by a password is the easiest account to take over through "
          "phishing or credential stuffing.",
    "R9": "Nobody in HR owns this personal account, so nobody is accountable for it and it cannot be "
          "deprovisioned through the normal offboarding process.",
    "R10": "Access from a previous role was never removed after the transfer. Privilege creep accumulates "
           "silently and often creates segregation-of-duties conflicts.",
}


def _clip(text: str, limit: int) -> str:
    text = re.sub(r"\s+\n", "\n", text).strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _facts(ev: dict[str, Any]) -> list[str]:
    keys = [
        ("employee_name", "Employee"), ("employee_title", "Title"), ("department", "Department"),
        ("hr_status", "HR status"), ("termination_date", "Termination date"),
        ("days_since_termination", "Days since termination"), ("contract_end_date", "Contract end date"),
        ("days_since_contract_end", "Days since contract end"), ("application", "Application"),
        ("account_id", "Account"), ("username", "Username"), ("account_type", "Account type"),
        ("role", "Role"), ("privilege_level", "Privilege"), ("mfa_enabled", "MFA enabled"),
        ("last_login", "Last login"), ("days_since_login", "Days since login"),
        ("baseline_max_privilege", "Baseline allows"), ("previous_department", "Previous department"),
        ("transfer_date", "Transfer date"), ("conflicting_role", "Conflicting role"),
        ("sod_rule_id", "SoD rule"), ("granted_by", "Granted by"), ("granted_at", "Granted at"),
    ]
    return [f"- {label}: {ev[k]}" for k, label in keys if k in ev and ev[k] not in (None, "")]


def explain_template(finding: dict[str, Any], evidence: dict[str, Any], action: str) -> dict[str, str]:
    """Template explanation + ticket for one finding."""
    rule_id = finding["rule_id"]
    rule = evidence.get("rule", {})
    title = finding["title"]
    action_text = ACTION_TEXT.get(action, action)
    summary = f"{title}. Rule {rule_id} ({rule.get('name', '')}) fired with {finding['severity']} severity."
    body = "\n".join([
        "Context:",
        f"AccessGuard access review flagged account {evidence.get('account_id')} in "
        f"{evidence.get('application')} under rule {rule_id} ({rule.get('name', '')}).",
        "",
        "Evidence:",
        *_facts(evidence),
        "",
        "Requested change:",
        f"{action_text} ({action}) for account {evidence.get('account_id')}.",
        "",
        "Acceptance criteria:",
        "- Change applied in the target system and confirmed by the system owner.",
        "- Evidence attached for the access-review audit record.",
    ])
    return {
        "summary": _clip(summary, 280),
        "business_risk": _clip(RISK_TEXT.get(rule_id, "This access does not match policy."), 600),
        "recommended_action": _clip(f"{action_text}. A human approver must confirm before the Executor acts.", 300),
        "ticket_title": _clip(f"[{finding['severity'].upper()}] {action_text}: {evidence.get('username')} "
                              f"({evidence.get('application')})", 120),
        "ticket_body": _clip(body, 1500),
    }


def summary_template(stats: dict[str, Any], top: list[dict[str, Any]]) -> str:
    """Template executive summary for a run."""
    sev = stats.get("by_severity", {})
    lines = [
        f"This access review covered {stats.get('accounts_reviewed', 0)} active accounts across "
        f"{len(stats.get('by_app', {}))} applications and found {stats.get('findings', 0)} risks: "
        f"{sev.get('critical', 0)} critical, {sev.get('high', 0)} high, {sev.get('medium', 0)} medium, "
        f"{sev.get('low', 0)} low. {stats.get('accepted_risks', 0)} documented exception(s) were accepted.",
        "",
        "Top risks:",
        *[f"- [{t['severity'].upper()}] {t['title']}" for t in top[:5]],
        "",
        f"Decide first: {stats.get('needs_security_admin', 0)} proposal(s) require a Security Admin "
        "(all critical findings and every separation-of-duties conflict). No access has been changed; "
        "every fix waits for a human decision.",
    ]
    return "\n".join(lines)


STOPWORDS = {"who", "what", "which", "the", "a", "an", "is", "are", "has", "have", "still", "but", "and", "or",
             "of", "in", "on", "to", "for", "with", "does", "do", "any", "all", "show", "me", "list", "that",
             "their", "there", "account", "accounts", "access"}


def ask_fallback(question: str, findings: list[dict[str, Any]]) -> tuple[str, list[int]]:
    """Keyword search over finding titles when no model is available."""
    words = {w for w in re.findall(r"[a-z0-9]+", question.lower()) if w not in STOPWORDS and len(w) > 1}
    synonyms = {"left": {"left", "terminated"}, "terminated": {"left", "terminated"}, "mfa": {"mfa"},
                "admin": {"admin", "owner"}, "contractor": {"contractor", "contract"}}
    expanded = set(words)
    for w in words:
        expanded |= synonyms.get(w, set())
    scored = []
    for f in findings:
        hay = f"{f['title']} {f['rule_name']} {f['app']}".lower()
        hits = sum(1 for w in expanded if w in hay)
        if hits:
            scored.append((hits, f))
    scored.sort(key=lambda x: (-x[0], -x[1]["score"]))
    matches = [f for _, f in scored[:8]]
    if not matches:
        return ("No finding in the latest review matches that question (keyword search; no model "
                "configured).", [])
    lines = ["Keyword matches in the latest review (template answer, no model configured):"]
    lines += [f"- #{f['id']} [{f['severity']}] {f['title']}" for f in matches]
    return "\n".join(lines), [f["id"] for f in matches]
