"""
Finding data models for SENTINEL scanner results.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity levels aligned with CIS benchmarks."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingStatus(str, Enum):
    """Status of a finding."""
    OPEN = "OPEN"
    REMEDIATED = "REMEDIATED"
    SUPPRESSED = "SUPPRESSED"
    IN_PROGRESS = "IN_PROGRESS"


class RemediationDifficulty(str, Enum):
    """Estimated difficulty of remediation."""
    TRIVIAL = "TRIVIAL"
    EASY = "EASY"
    MODERATE = "MODERATE"
    HARD = "HARD"
    COMPLEX = "COMPLEX"


@dataclass
class RemediationAction:
    """A concrete remediation action the RL agent can take."""
    action_id: str
    description: str
    service: str
    api_call: str
    parameters: dict[str, Any] = field(default_factory=dict)
    difficulty: RemediationDifficulty = RemediationDifficulty.MODERATE
    reversible: bool = True


@dataclass
class Finding:
    """A single security finding from a CIS benchmark scan."""
    rule_id: str
    title: str
    description: str
    severity: str
    service: str
    resource_type: str
    resource_id: str | None = None
    resource_arn: str | None = None
    region: str = "us-east-1"
    account_id: str | None = None
    status: str = FindingStatus.OPEN.value
    compliance_frameworks: list[str] = field(default_factory=list)
    remediation: RemediationAction | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    finding_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = field(default_factory=datetime.utcnow)
    cis_section: str = ""
    risk_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to dictionary."""
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        """Deserialize finding from dictionary."""
        if "timestamp" in data and isinstance(data["timestamp"], str):
            data["timestamp"] = datetime.fromisoformat(data["timestamp"])
        if "remediation" in data and isinstance(data["remediation"], dict):
            data["remediation"] = RemediationAction(**data["remediation"])
        return cls(**data)

    @property
    def severity_score(self) -> float:
        """Numeric severity score for RL state space."""
        scores = {
            Severity.CRITICAL.value: 1.0,
            Severity.HIGH.value: 0.8,
            Severity.MEDIUM.value: 0.5,
            Severity.LOW.value: 0.3,
            Severity.INFO.value: 0.1,
        }
        return scores.get(self.severity, 0.0)


@dataclass
class ScanResult:
    """Aggregated results from a complete scan."""
    findings: list[Finding] = field(default_factory=list)
    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    started_at: datetime = field(default_factory=datetime.utcnow)
    completed_at: datetime | None = None
    account_id: str | None = None
    region: str = "us-east-1"
    rules_evaluated: int = 0
    rules_passed: int = 0
    rules_failed: int = 0

    @property
    def pass_rate(self) -> float:
        if self.rules_evaluated == 0:
            return 0.0
        return self.rules_passed / self.rules_evaluated * 100.0

    def summary(self) -> dict[str, Any]:
        """Summary statistics."""
        by_severity: dict[str, int] = {}
        by_service: dict[str, int] = {}
        for f in self.findings:
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
            by_service[f.service] = by_service.get(f.service, 0) + 1
        return {
            "scan_id": self.scan_id,
            "total_findings": len(self.findings),
            "by_severity": by_severity,
            "by_service": by_service,
            "pass_rate": self.pass_rate,
            "rules_evaluated": self.rules_evaluated,
        }
