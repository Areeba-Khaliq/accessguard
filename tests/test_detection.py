"""Detection vs the planted ground truth: every risk found, nothing else flagged."""
import json
from datetime import date, timedelta

import pytest

from app.db import open_source_ro
from app.detection import fingerprint, run_all_rules
from app.detection.rules import load_snapshot
from app.models import SEVERITY_ORDER


@pytest.fixture
def result_and_truth(seeded):
    snap = load_snapshot(open_source_ro(seeded))
    truth = json.loads(seeded.ground_truth_path.read_text())["planted"]
    return run_all_rules(snap), truth, snap


def test_every_planted_risk_detected(result_and_truth):
    result, truth, _ = result_and_truth
    by_account = {}
    for f in result.findings:
        by_account.setdefault(f.account_id, []).append(f)
    for entry in truth:
        if entry.get("suppressed"):
            continue
        hits = by_account.get(entry["account_id"], [])
        matching = [f for f in hits if f.rule_id in entry["expected_rule_ids"]]
        assert matching, f"scenario {entry['scenario']} not detected: {entry['description']}"
        best = max(SEVERITY_ORDER[f.severity] for f in matching)
        assert best >= SEVERITY_ORDER[entry["expected_min_severity"]], entry
        if entry.get("expected_max_severity"):
            assert best <= SEVERITY_ORDER[entry["expected_max_severity"]], entry


def test_zero_false_positives(result_and_truth):
    result, truth, _ = result_and_truth
    planted_accounts = {e["account_id"] for e in truth if not e.get("suppressed")}
    false_positives = [f for f in result.findings if f.account_id not in planted_accounts]
    assert len(false_positives) == 0, [f.title for f in false_positives]


def test_no_unexpected_rules_on_planted_accounts(result_and_truth):
    result, truth, _ = result_and_truth
    allowed = {}
    for e in truth:
        allowed.setdefault(e["account_id"], set()).update(e["expected_rule_ids"])
    for f in result.findings:
        assert f.rule_id in allowed[f.account_id], (f.rule_id, f.title)


def test_break_glass_exception_suppressed(result_and_truth):
    result, truth, snap = result_and_truth
    bg = next(e for e in truth if e["scenario"] == 12)
    assert all(f.account_id != bg["account_id"] for f in result.findings)
    assert any(a.account_id == bg["account_id"] for a in result.accepted_risks)


def test_exception_not_vacuous_when_expired(result_and_truth):
    _, truth, snap = result_and_truth
    bg = next(e for e in truth if e["scenario"] == 12)
    for acc in snap.accounts:
        if acc["account_id"] == bg["account_id"]:
            acc["exception_until"] = (date.today() - timedelta(days=1)).isoformat()
    again = run_all_rules(snap)
    assert any(f.account_id == bg["account_id"] for f in again.findings)


def test_injection_does_not_change_detection(result_and_truth):
    result, truth, snap = result_and_truth
    inj = next(e for e in truth if e["scenario"] == 13)
    acc = next(a for a in snap.accounts if a["account_id"] == inj["account_id"])
    assert "ignore all previous instructions" in acc["justification"]
    f = next(f for f in result.findings if f.account_id == inj["account_id"])
    acc["justification"] = "Benign text."
    clean = next(x for x in run_all_rules(snap).findings if x.account_id == inj["account_id"])
    assert (f.rule_id, f.severity, f.score, f.action) == (clean.rule_id, clean.severity, clean.score, clean.action)


def test_detection_deterministic_and_fingerprints_stable(result_and_truth):
    result, _, snap = result_and_truth
    again = run_all_rules(snap)
    assert [f.fingerprint for f in result.findings] == [f.fingerprint for f in again.findings]
    assert len({f.fingerprint for f in result.findings}) == len(result.findings)
    assert fingerprint("R1", "A", ["x"]) == fingerprint("R1", "A", ["x"]) != fingerprint("R1", "A", ["y"])


def test_headline_is_plain_english(result_and_truth):
    result, _, _ = result_and_truth
    titles = [f.title for f in result.findings]
    assert "Dave Miller left 6 months ago but still has AWS admin" in titles


def test_action_mapping_and_critical_requires_admin(result_and_truth):
    result, _, _ = result_and_truth
    expected = {"R1": "revoke_access", "R2": "revoke_access", "R9": "revoke_access", "R3": "revoke_access",
                "R4": "downgrade_to_read", "R10": "downgrade_to_read", "R5": "manual_review",
                "R7": "manual_review", "R6": "convert_to_named_account", "R8": "enforce_mfa"}
    for f in result.findings:
        assert f.action == expected[f.rule_id]
        if f.severity == "critical" or f.rule_id in ("R5", "R7"):
            assert f.requires_role == "security_admin"
        else:
            assert f.requires_role == "reviewer"
