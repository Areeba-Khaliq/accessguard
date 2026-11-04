import pytest

from app.detection.scoring import score_finding, severity_for, termination_points


@pytest.mark.parametrize("score,band", [(100, "critical"), (80, "critical"), (79, "high"), (60, "high"),
                                        (59, "medium"), (35, "medium"), (34, "low"), (0, "low")])
def test_bands(score, band):
    assert severity_for(score) == band


@pytest.mark.parametrize("kwargs,expected_score", [
    # base × app × rule only
    (dict(rule_id="R4", privilege="admin", criticality="medium"), 63),
    (dict(rule_id="R10", privilege="write", criticality="high"), 54),
    (dict(rule_id="R5", privilege="read", criticality="low"), 18),
    # +15 no MFA (interactive only)
    (dict(rule_id="R8", privilege="admin", criticality="low", mfa_enabled=False), 59),
    (dict(rule_id="R8", privilege="admin", criticality="low", mfa_enabled=False, interactive=False), 44),
    # +10 dormant > 90 days, and never-logged-in counts as dormant
    (dict(rule_id="R3", privilege="write", criticality="high", days_since_login=140), 58),
    (dict(rule_id="R3", privilege="write", criticality="high", days_since_login=90), 48),
    (dict(rule_id="R3", privilege="write", criticality="high", days_since_login=None), 58),
    # termination modifier scales to +20 at 180 days, only for R1/R2
    (dict(rule_id="R1", privilege="read", criticality="medium", days_since_end=90), 40),
    (dict(rule_id="R1", privilege="read", criticality="medium", days_since_end=3), 30),
    (dict(rule_id="R4", privilege="read", criticality="medium", days_since_end=180), 22),
    # +10 shared account
    (dict(rule_id="R6", privilege="write", criticality="low", shared=True), 48),
    # clamp to 100
    (dict(rule_id="R1", privilege="admin", criticality="high", days_since_end=400, mfa_enabled=False), 100),
])
def test_scores(kwargs, expected_score):
    assert score_finding(**kwargs).score == expected_score


def test_termination_points_caps():
    assert termination_points(None) == 0
    assert termination_points(0) == 0
    assert termination_points(90) == 10
    assert termination_points(180) == 20
    assert termination_points(1000) == 20


def test_breakdown_lists_modifiers():
    b = score_finding("R6", "admin", "high", mfa_enabled=False, shared=True)
    names = [m for m, _ in b.modifiers]
    assert names == ["no MFA", "shared / generic account"]
    assert b.as_dict()["severity"] == "critical"
