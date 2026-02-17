"""Tests for the Finding data models."""

from sentinel.scanner.findings import (
    Finding,
    RemediationAction,
    RemediationDifficulty,
    ScanResult,
    Severity,
)


def test_finding_creation():
    finding = Finding(
        rule_id="CIS-4.1",
        title="Open SSH",
        description="Security group allows SSH from 0.0.0.0/0",
        severity=Severity.CRITICAL.value,
        service="EC2",
        resource_type="AWS::EC2::SecurityGroup",
        resource_id="sg-12345",
    )
    assert finding.rule_id == "CIS-4.1"
    assert finding.severity == "CRITICAL"
    assert finding.severity_score == 1.0


def test_finding_serialization():
    finding = Finding(
        rule_id="CIS-2.1.3",
        title="No encryption",
        description="S3 bucket not encrypted",
        severity=Severity.HIGH.value,
        service="S3",
        resource_type="AWS::S3::Bucket",
        resource_id="test-bucket",
    )
    d = finding.to_dict()
    assert d["rule_id"] == "CIS-2.1.3"
    assert "timestamp" in d

    restored = Finding.from_dict(d)
    assert restored.rule_id == finding.rule_id
    assert restored.severity == finding.severity


def test_finding_with_remediation():
    remediation = RemediationAction(
        action_id="enable_encryption",
        description="Enable AES-256 on bucket",
        service="S3",
        api_call="s3:PutBucketEncryption",
        difficulty=RemediationDifficulty.EASY,
    )
    finding = Finding(
        rule_id="CIS-2.1.3",
        title="No encryption",
        description="S3 bucket not encrypted",
        severity=Severity.HIGH.value,
        service="S3",
        resource_type="AWS::S3::Bucket",
        resource_id="test-bucket",
        remediation=remediation,
    )
    assert finding.remediation is not None
    assert finding.remediation.difficulty == RemediationDifficulty.EASY


def test_scan_result_summary():
    result = ScanResult()
    result.rules_evaluated = 50
    result.rules_passed = 40
    result.rules_failed = 10
    result.findings = [
        Finding(
            rule_id=f"CIS-{i}",
            title=f"Finding {i}",
            description="Test",
            severity="HIGH",
            service="S3",
            resource_type="AWS::S3::Bucket",
        )
        for i in range(5)
    ]

    summary = result.summary()
    assert summary["total_findings"] == 5
    assert summary["pass_rate"] == 80.0
    assert summary["rules_evaluated"] == 50
