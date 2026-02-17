"""Tests for compliance scoring."""

from sentinel.compliance.cis import calculate_cis_score, get_cis_controls
from sentinel.compliance.soc2 import calculate_soc2_score
from sentinel.compliance.hipaa import calculate_hipaa_score
from sentinel.compliance.scoreboard import ComplianceScoreboard
from sentinel.scanner.findings import Finding, Severity


def _make_finding(rule_id: str, severity: str = "HIGH") -> Finding:
    return Finding(
        rule_id=rule_id,
        title=f"Test {rule_id}",
        description="Test finding",
        severity=severity,
        service="IAM",
        resource_type="AWS::IAM::User",
        resource_id="test-resource",
    )


def test_cis_perfect_score():
    score = calculate_cis_score([])
    assert score == 100.0


def test_cis_with_failures():
    findings = [_make_finding("CIS-1.1"), _make_finding("CIS-4.1")]
    score = calculate_cis_score(findings)
    assert 0 < score < 100


def test_soc2_score():
    findings = [_make_finding("CIS-1.1"), _make_finding("CIS-1.2")]
    score = calculate_soc2_score(findings)
    assert 0 < score <= 100


def test_hipaa_score():
    findings = [_make_finding("CIS-2.1.3"), _make_finding("CIS-RDS-2")]
    score = calculate_hipaa_score(findings)
    assert 0 < score <= 100


def test_scoreboard():
    scoreboard = ComplianceScoreboard()
    findings = [_make_finding("CIS-4.1"), _make_finding("CIS-3.1")]
    scores = scoreboard.calculate_scores(findings, ["cis", "soc2", "hipaa"])
    assert "cis" in scores
    assert "soc2" in scores
    assert "hipaa" in scores
    assert all(0 <= s <= 100 for s in scores.values())


def test_cis_controls_exist():
    controls = get_cis_controls()
    assert len(controls) > 25  # We defined ~30 controls
    assert "CIS-1.1" in controls
    assert "CIS-4.1" in controls
