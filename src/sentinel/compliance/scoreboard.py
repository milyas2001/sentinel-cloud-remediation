"""
Real-time Compliance Scoreboard.

Aggregates findings across multiple compliance frameworks and provides
a unified scoring interface.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sentinel.compliance.cis import calculate_cis_score, get_cis_controls
from sentinel.compliance.soc2 import calculate_soc2_score, get_soc2_report
from sentinel.compliance.hipaa import calculate_hipaa_score, get_hipaa_report

logger = logging.getLogger(__name__)


@dataclass
class ComplianceSnapshot:
    """A point-in-time compliance score snapshot."""
    timestamp: datetime = field(default_factory=datetime.utcnow)
    scores: dict[str, float] = field(default_factory=dict)
    total_findings: int = 0
    critical_findings: int = 0
    high_findings: int = 0


class ComplianceScoreboard:
    """
    Unified compliance scoring across CIS, SOC 2, and HIPAA.

    Maintains a history of snapshots for trend analysis.
    """

    def __init__(self) -> None:
        self._history: list[ComplianceSnapshot] = []

    def calculate_scores(
        self,
        findings: list[Any],
        frameworks: list[str] | None = None,
    ) -> dict[str, float]:
        """
        Calculate compliance scores for specified frameworks.

        Args:
            findings: List of Finding objects from scanner.
            frameworks: List of framework names to score. Defaults to all.

        Returns:
            Dictionary mapping framework name to score (0-100).
        """
        if frameworks is None:
            frameworks = ["cis", "soc2", "hipaa"]

        scores: dict[str, float] = {}

        for framework in frameworks:
            framework_lower = framework.lower()
            if framework_lower == "cis":
                scores["cis"] = calculate_cis_score(findings)
            elif framework_lower == "soc2":
                scores["soc2"] = calculate_soc2_score(findings)
            elif framework_lower == "hipaa":
                scores["hipaa"] = calculate_hipaa_score(findings)

        # Record snapshot
        critical = sum(1 for f in findings if getattr(f, "severity", "") == "CRITICAL")
        high = sum(1 for f in findings if getattr(f, "severity", "") == "HIGH")

        snapshot = ComplianceSnapshot(
            scores=scores,
            total_findings=len(findings),
            critical_findings=critical,
            high_findings=high,
        )
        self._history.append(snapshot)

        return scores

    def get_detailed_report(
        self,
        findings: list[Any],
        frameworks: list[str] | None = None,
    ) -> dict[str, Any]:
        """
        Generate a detailed compliance report across all frameworks.

        Returns:
            Detailed report with per-control/criteria status.
        """
        scores = self.calculate_scores(findings, frameworks)

        report: dict[str, Any] = {
            "scores": scores,
            "overall_score": sum(scores.values()) / max(len(scores), 1),
            "total_findings": len(findings),
            "by_severity": self._count_by_severity(findings),
            "by_service": self._count_by_service(findings),
            "timestamp": datetime.utcnow().isoformat(),
        }

        if "soc2" in scores:
            report["soc2_detail"] = get_soc2_report(findings)
        if "hipaa" in scores:
            report["hipaa_detail"] = get_hipaa_report(findings)

        return report

    def get_trend(self, last_n: int = 30) -> list[dict[str, Any]]:
        """Get compliance score trend over time."""
        snapshots = self._history[-last_n:]
        return [
            {
                "timestamp": s.timestamp.isoformat(),
                "scores": s.scores,
                "total_findings": s.total_findings,
                "critical_findings": s.critical_findings,
            }
            for s in snapshots
        ]

    @staticmethod
    def _count_by_severity(findings: list[Any]) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in findings:
            sev = getattr(f, "severity", "UNKNOWN")
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    @staticmethod
    def _count_by_service(findings: list[Any]) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in findings:
            svc = getattr(f, "service", "UNKNOWN")
            counts[svc] = counts.get(svc, 0) + 1
        return counts
