"""
State space representation for the Cloud Security RL environment.

The state encodes:
- Per-finding features (severity, service, resource type)
- Resource dependency information
- Historical remediation context
- Compliance posture
"""

from __future__ import annotations

import numpy as np
from dataclasses import dataclass, field
from typing import Any

# Service encoding (one-hot indices)
SERVICE_ENCODING: dict[str, int] = {
    "IAM": 0, "S3": 1, "EC2": 2, "RDS": 3, "CloudTrail": 4,
    "VPC": 5, "Lambda": 6, "KMS": 7, "CloudWatch": 8, "GuardDuty": 9,
    "Config": 10, "SNS": 11, "ELB": 12, "EFS": 13, "OTHER": 14,
}
NUM_SERVICES = len(SERVICE_ENCODING)

# Severity encoding
SEVERITY_ENCODING: dict[str, float] = {
    "CRITICAL": 1.0,
    "HIGH": 0.8,
    "MEDIUM": 0.5,
    "LOW": 0.3,
    "INFO": 0.1,
}

# Resource type encoding
RESOURCE_TYPE_ENCODING: dict[str, int] = {
    "AWS::IAM::User": 0, "AWS::IAM::Role": 1, "AWS::IAM::Policy": 2,
    "AWS::IAM::Root": 3, "AWS::IAM::AccessKey": 4,
    "AWS::IAM::AccountPasswordPolicy": 5,
    "AWS::S3::Bucket": 6, "AWS::EC2::SecurityGroup": 7,
    "AWS::EC2::Instance": 8, "AWS::EC2::Volume": 9, "AWS::EC2::VPC": 10,
    "AWS::RDS::DBInstance": 11, "AWS::CloudTrail::Trail": 12,
    "AWS::KMS::Key": 13, "AWS::Lambda::Function": 14,
    "AWS::Logs::LogGroup": 15, "AWS::Logs::MetricFilter": 16,
    "AWS::GuardDuty::Detector": 17, "AWS::Config::ConfigurationRecorder": 18,
    "AWS::SNS::Topic": 19, "AWS::ElasticLoadBalancingV2::LoadBalancer": 20,
    "AWS::ElasticLoadBalancingV2::Listener": 21,
    "AWS::EFS::FileSystem": 22,
    "OTHER": 23,
}
NUM_RESOURCE_TYPES = len(RESOURCE_TYPE_ENCODING)

# Maximum number of findings in the state
MAX_FINDINGS = 50

# Feature vector size per finding
# severity(1) + service_onehot(15) + resource_type_onehot(24) +
# has_remediation(1) + difficulty(1) + reversible(1) + dependency_count(1)
FINDING_FEATURE_SIZE = 1 + NUM_SERVICES + NUM_RESOURCE_TYPES + 1 + 1 + 1 + 1

# Global context features: compliance_score(3) + total_findings(1) +
# critical_count(1) + high_count(1) + steps_taken(1)
GLOBAL_FEATURE_SIZE = 7

# Total observation size
OBS_SIZE = MAX_FINDINGS * FINDING_FEATURE_SIZE + GLOBAL_FEATURE_SIZE


@dataclass
class CloudState:
    """Represents the current state of the cloud environment for RL."""

    finding_features: np.ndarray = field(
        default_factory=lambda: np.zeros((MAX_FINDINGS, FINDING_FEATURE_SIZE), dtype=np.float32)
    )
    num_active_findings: int = 0
    compliance_scores: dict[str, float] = field(default_factory=dict)
    steps_taken: int = 0
    dependency_counts: dict[str, int] = field(default_factory=dict)

    def to_observation(self) -> np.ndarray:
        """Convert state to flat observation vector for the RL agent."""
        obs = np.zeros(OBS_SIZE, dtype=np.float32)

        # Finding features (flattened)
        finding_flat = self.finding_features.flatten()
        obs[:len(finding_flat)] = finding_flat

        # Global context
        offset = MAX_FINDINGS * FINDING_FEATURE_SIZE
        obs[offset] = self.compliance_scores.get("cis", 0.0) / 100.0
        obs[offset + 1] = self.compliance_scores.get("soc2", 0.0) / 100.0
        obs[offset + 2] = self.compliance_scores.get("hipaa", 0.0) / 100.0
        obs[offset + 3] = min(self.num_active_findings / MAX_FINDINGS, 1.0)

        # Count findings by severity
        critical_count = 0
        high_count = 0
        for i in range(min(self.num_active_findings, MAX_FINDINGS)):
            sev = self.finding_features[i][0]
            if sev >= 0.9:
                critical_count += 1
            elif sev >= 0.7:
                high_count += 1
        obs[offset + 4] = min(critical_count / 10.0, 1.0)
        obs[offset + 5] = min(high_count / 20.0, 1.0)
        obs[offset + 6] = min(self.steps_taken / 100.0, 1.0)

        return obs

    @staticmethod
    def encode_finding(finding: Any, dependency_count: int = 0) -> np.ndarray:
        """Encode a single finding into a feature vector."""
        features = np.zeros(FINDING_FEATURE_SIZE, dtype=np.float32)
        idx = 0

        # Severity
        features[idx] = SEVERITY_ENCODING.get(finding.severity, 0.0)
        idx += 1

        # Service one-hot
        service_idx = SERVICE_ENCODING.get(finding.service, SERVICE_ENCODING["OTHER"])
        features[idx + service_idx] = 1.0
        idx += NUM_SERVICES

        # Resource type one-hot
        rtype_idx = RESOURCE_TYPE_ENCODING.get(
            finding.resource_type, RESOURCE_TYPE_ENCODING["OTHER"]
        )
        features[idx + rtype_idx] = 1.0
        idx += NUM_RESOURCE_TYPES

        # Remediation available
        features[idx] = 1.0 if finding.remediation is not None else 0.0
        idx += 1

        # Difficulty
        difficulty_map = {
            "TRIVIAL": 0.1, "EASY": 0.3, "MODERATE": 0.5,
            "HARD": 0.7, "COMPLEX": 1.0,
        }
        if finding.remediation:
            features[idx] = difficulty_map.get(
                finding.remediation.difficulty.value
                if hasattr(finding.remediation.difficulty, "value")
                else str(finding.remediation.difficulty),
                0.5,
            )
        idx += 1

        # Reversible
        if finding.remediation:
            features[idx] = 1.0 if finding.remediation.reversible else 0.0
        idx += 1

        # Dependency count (normalized)
        features[idx] = min(dependency_count / 10.0, 1.0)

        return features
