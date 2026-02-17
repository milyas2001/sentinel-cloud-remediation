"""
SOC 2 Type II compliance rules and scoring.

Maps CIS findings to SOC 2 Trust Service Criteria (TSC).
"""

from __future__ import annotations

from typing import Any

# SOC 2 Trust Service Criteria mapped to CIS rules
SOC2_CRITERIA: dict[str, dict[str, Any]] = {
    "CC1.1": {
        "title": "Control Environment: Integrity and Ethical Values",
        "category": "control_environment",
        "mapped_rules": [],
        "weight": 0.5,
    },
    "CC2.1": {
        "title": "Communication: Internal Communication",
        "category": "communication",
        "mapped_rules": [],
        "weight": 0.5,
    },
    "CC3.1": {
        "title": "Risk Assessment: Specification of Objectives",
        "category": "risk_assessment",
        "mapped_rules": ["CIS-GD-1", "CIS-CONFIG-1"],
        "weight": 0.8,
    },
    "CC5.1": {
        "title": "Control Activities: Selection and Development",
        "category": "control_activities",
        "mapped_rules": [
            "CIS-1.5", "CIS-1.6", "CIS-1.7", "CIS-1.8", "CIS-1.9", "CIS-1.10",
        ],
        "weight": 0.7,
    },
    "CC6.1": {
        "title": "Logical and Physical Access: Logical Access",
        "category": "access",
        "mapped_rules": [
            "CIS-1.1", "CIS-1.2", "CIS-1.3", "CIS-1.4",
            "CIS-1.11", "CIS-1.12", "CIS-1.13", "CIS-1.14",
            "CIS-IAM-ADMIN-1", "CIS-IAM-INLINE-1",
        ],
        "weight": 1.0,
    },
    "CC6.2": {
        "title": "Logical and Physical Access: Prior to Granting Access",
        "category": "access",
        "mapped_rules": ["CIS-1.2", "CIS-1.12", "CIS-1.14"],
        "weight": 0.9,
    },
    "CC6.3": {
        "title": "Logical and Physical Access: New Access & Authentication",
        "category": "access",
        "mapped_rules": [
            "CIS-1.2", "CIS-1.5", "CIS-1.6", "CIS-1.7", "CIS-1.8", "CIS-1.9",
        ],
        "weight": 0.8,
    },
    "CC6.6": {
        "title": "Logical and Physical Access: Security for Transmission",
        "category": "access",
        "mapped_rules": [
            "CIS-2.1.1", "CIS-2.1.3", "CIS-3.4",
            "CIS-RDS-2", "CIS-EC2-1", "CIS-EFS-1",
            "CIS-ELB-2",
        ],
        "weight": 1.0,
    },
    "CC6.7": {
        "title": "Logical and Physical Access: Restrict Information Movement",
        "category": "access",
        "mapped_rules": [
            "CIS-4.1", "CIS-4.2", "CIS-4.3", "CIS-4.5",
            "CIS-2.1.4",
        ],
        "weight": 1.0,
    },
    "CC6.8": {
        "title": "Logical and Physical Access: Prevention of Unauthorized Software",
        "category": "access",
        "mapped_rules": ["CIS-EC2-2", "CIS-LAMBDA-2"],
        "weight": 0.7,
    },
    "CC7.1": {
        "title": "System Operations: Detection Measures",
        "category": "operations",
        "mapped_rules": [
            "CIS-3.1", "CIS-3.2", "CIS-3.3", "CIS-3.4",
            "CIS-4.4", "CIS-GD-1",
        ],
        "weight": 1.0,
    },
    "CC7.2": {
        "title": "System Operations: Monitoring Activities",
        "category": "operations",
        "mapped_rules": [
            "CIS-MON-1", "CIS-MON-2", "CIS-MON-3",
            "CIS-4.4", "CIS-CONFIG-1",
        ],
        "weight": 0.9,
    },
    "CC7.3": {
        "title": "System Operations: Evaluating Events",
        "category": "operations",
        "mapped_rules": ["CIS-MON-2", "CIS-MON-3", "CIS-GD-1"],
        "weight": 0.8,
    },
    "CC8.1": {
        "title": "Change Management: Changes to Infrastructure & Software",
        "category": "change_management",
        "mapped_rules": ["CIS-3.1", "CIS-CONFIG-1"],
        "weight": 0.7,
    },
    "CC9.1": {
        "title": "Risk Mitigation: Identifies and Assesses Risks",
        "category": "risk_mitigation",
        "mapped_rules": ["CIS-GD-1", "CIS-CONFIG-1"],
        "weight": 0.8,
    },
    "A1.1": {
        "title": "Availability: Capacity Management",
        "category": "availability",
        "mapped_rules": ["CIS-RDS-4"],
        "weight": 0.7,
    },
    "A1.2": {
        "title": "Availability: Recovery and Business Continuity",
        "category": "availability",
        "mapped_rules": ["CIS-RDS-3", "CIS-2.1.2"],
        "weight": 0.8,
    },
}


def calculate_soc2_score(findings: list[Any]) -> float:
    """
    Calculate SOC 2 compliance score.

    Based on how many mapped CIS rules pass/fail.
    """
    failed_rules = {f.rule_id for f in findings if hasattr(f, "rule_id")}

    total_weight = 0.0
    passed_weight = 0.0

    for criteria_id, criteria in SOC2_CRITERIA.items():
        weight = criteria["weight"]
        mapped = criteria["mapped_rules"]
        total_weight += weight

        if not mapped:
            passed_weight += weight
            continue

        # Criteria passes if majority of mapped rules pass
        failed_count = sum(1 for r in mapped if r in failed_rules)
        pass_ratio = 1.0 - (failed_count / len(mapped)) if mapped else 1.0
        passed_weight += weight * pass_ratio

    if total_weight == 0:
        return 100.0

    return (passed_weight / total_weight) * 100.0


def get_soc2_report(findings: list[Any]) -> dict[str, Any]:
    """Generate a detailed SOC 2 compliance report."""
    failed_rules = {f.rule_id for f in findings if hasattr(f, "rule_id")}

    criteria_results: dict[str, dict[str, Any]] = {}
    for criteria_id, criteria in SOC2_CRITERIA.items():
        mapped = criteria["mapped_rules"]
        failed = [r for r in mapped if r in failed_rules]
        passed = [r for r in mapped if r not in failed_rules]

        criteria_results[criteria_id] = {
            "title": criteria["title"],
            "category": criteria["category"],
            "status": "PASS" if not failed else "FAIL",
            "passed_rules": passed,
            "failed_rules": failed,
            "pass_rate": len(passed) / len(mapped) * 100 if mapped else 100.0,
        }

    return {
        "overall_score": calculate_soc2_score(findings),
        "criteria": criteria_results,
    }
