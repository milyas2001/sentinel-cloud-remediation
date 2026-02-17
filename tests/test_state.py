"""Tests for the RL state space representation."""

import numpy as np

from sentinel.agent.state import (
    CloudState,
    OBS_SIZE,
    MAX_FINDINGS,
    FINDING_FEATURE_SIZE,
)
from sentinel.scanner.findings import (
    Finding,
    RemediationAction,
    RemediationDifficulty,
    Severity,
)


def test_observation_shape():
    state = CloudState()
    obs = state.to_observation()
    assert obs.shape == (OBS_SIZE,)
    assert obs.dtype == np.float32


def test_encode_finding():
    finding = Finding(
        rule_id="CIS-4.1",
        title="Open SSH",
        description="Test",
        severity=Severity.CRITICAL.value,
        service="EC2",
        resource_type="AWS::EC2::SecurityGroup",
        resource_id="sg-test",
        remediation=RemediationAction(
            action_id="fix",
            description="Fix",
            service="EC2",
            api_call="ec2:RevokeSecurityGroupIngress",
            difficulty=RemediationDifficulty.EASY,
        ),
    )
    features = CloudState.encode_finding(finding, dependency_count=5)
    assert features.shape == (FINDING_FEATURE_SIZE,)
    assert features[0] == 1.0  # CRITICAL severity


def test_state_with_findings():
    state = CloudState()
    findings = [
        Finding(
            rule_id=f"CIS-{i}",
            title=f"Finding {i}",
            description="Test",
            severity="HIGH",
            service="EC2",
            resource_type="AWS::EC2::SecurityGroup",
            resource_id=f"sg-{i}",
        )
        for i in range(5)
    ]

    for i, f in enumerate(findings):
        state.finding_features[i] = CloudState.encode_finding(f)

    state.num_active_findings = 5
    state.compliance_scores = {"cis": 70.0, "soc2": 65.0, "hipaa": 60.0}

    obs = state.to_observation()
    assert obs.shape == (OBS_SIZE,)
    # Findings should have non-zero values
    assert np.any(obs[:MAX_FINDINGS * FINDING_FEATURE_SIZE] != 0)
