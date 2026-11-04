"""Deterministic risk scoring.

``score = clamp(base_by_privilege × app_criticality_weight × rule_weight + modifiers, 0, 100)``

Severity bands: critical ≥ 80, high ≥ 60, medium ≥ 35, else low. The weights below are the single
source of truth and are documented in ARCHITECTURE.md.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

BASE_BY_PRIVILEGE = {"admin": 70, "write": 50, "read": 25}
APP_CRITICALITY_WEIGHT = {"high": 1.2, "medium": 1.0, "low": 0.7}
RULE_WEIGHT = {
    "R1": 1.2,  # orphaned access (terminated employee)
    "R2": 1.1,  # expired contractor
    "R3": 0.8,  # dormant privileged
    "R4": 0.9,  # over-privileged vs baseline
    "R5": 1.0,  # separation of duties
    "R6": 1.1,  # shared / generic privileged account
    "R7": 1.0,  # self-approval
    "R8": 0.9,  # privileged without MFA
    "R9": 1.0,  # orphan account (no HR record)
    "R10": 0.9,  # transferred-employee privilege creep
}
MOD_NO_MFA = 15
MOD_DORMANT = 10
MOD_SHARED = 10
MOD_TERMINATION_MAX = 20
TERMINATION_FULL_DAYS = 180  # +20 is reached at 180 days since termination / contract end
DORMANT_DAYS = 90
SEVERITY_BANDS = [(80, "critical"), (60, "high"), (35, "medium"), (0, "low")]


def severity_for(score: int) -> str:
    """Map a 0-100 score to a severity band."""
    for threshold, name in SEVERITY_BANDS:
        if score >= threshold:
            return name
    return "low"


@dataclass
class ScoreBreakdown:
    """Every number that went into a score, so the UI can show the working."""

    base: int
    app_weight: float
    rule_weight: float
    weighted: float
    modifiers: list[tuple[str, int]] = field(default_factory=list)
    score: int = 0
    severity: str = "low"

    def as_dict(self) -> dict[str, Any]:
        return {
            "base": self.base,
            "app_weight": self.app_weight,
            "rule_weight": self.rule_weight,
            "weighted": self.weighted,
            "modifiers": [{"name": n, "points": p} for n, p in self.modifiers],
            "score": self.score,
            "severity": self.severity,
        }


def termination_points(days_since_end: int | None) -> int:
    """+0..+20 scaled linearly by days since termination/contract end (capped at 180 days)."""
    if days_since_end is None or days_since_end <= 0:
        return 0
    return min(MOD_TERMINATION_MAX, round(MOD_TERMINATION_MAX * days_since_end / TERMINATION_FULL_DAYS))


def score_finding(
    rule_id: str,
    privilege: str,
    criticality: str,
    *,
    mfa_enabled: bool = True,
    interactive: bool = True,
    days_since_login: int | None = 0,
    days_since_end: int | None = None,
    shared: bool = False,
) -> ScoreBreakdown:
    """Score one finding. ``days_since_login=None`` means the account never logged in."""
    base = BASE_BY_PRIVILEGE[privilege]
    app_w = APP_CRITICALITY_WEIGHT[criticality]
    rule_w = RULE_WEIGHT[rule_id]
    weighted = round(base * app_w * rule_w, 2)
    mods: list[tuple[str, int]] = []
    if not mfa_enabled and interactive:
        mods.append(("no MFA", MOD_NO_MFA))
    if days_since_login is None or days_since_login > DORMANT_DAYS:
        mods.append((f"dormant > {DORMANT_DAYS} days", MOD_DORMANT))
    if rule_id in ("R1", "R2"):
        pts = termination_points(days_since_end)
        if pts:
            mods.append((f"{days_since_end} days since end of employment/contract", pts))
    if shared:
        mods.append(("shared / generic account", MOD_SHARED))
    total = weighted + sum(p for _, p in mods)
    score = int(round(max(0.0, min(100.0, total))))
    return ScoreBreakdown(base, app_w, rule_w, weighted, mods, score, severity_for(score))
