"""
CIS AWS Foundations Benchmark compliance rules and scoring.
"""

from __future__ import annotations

from typing import Any

# CIS AWS Foundations Benchmark v3.0 control mapping
CIS_CONTROLS: dict[str, dict[str, Any]] = {
    # 1.x -- Identity and Access Management
    "CIS-1.1": {
        "title": "Avoid the use of root account",
        "section": "1.1",
        "level": 1,
        "weight": 1.0,
        "category": "identity",
    },
    "CIS-1.2": {
        "title": "Ensure MFA is enabled for all IAM users with console access",
        "section": "1.2",
        "level": 1,
        "weight": 1.0,
        "category": "identity",
    },
    "CIS-1.3": {
        "title": "Ensure credentials unused for 90 days are disabled",
        "section": "1.3",
        "level": 1,
        "weight": 0.8,
        "category": "identity",
    },
    "CIS-1.4": {
        "title": "Ensure access keys are rotated every 90 days",
        "section": "1.4",
        "level": 1,
        "weight": 0.8,
        "category": "identity",
    },
    "CIS-1.5": {
        "title": "Ensure IAM password policy requires uppercase",
        "section": "1.5",
        "level": 1,
        "weight": 0.5,
        "category": "identity",
    },
    "CIS-1.6": {
        "title": "Ensure IAM password policy requires lowercase",
        "section": "1.6",
        "level": 1,
        "weight": 0.5,
        "category": "identity",
    },
    "CIS-1.7": {
        "title": "Ensure IAM password policy requires symbols",
        "section": "1.7",
        "level": 1,
        "weight": 0.5,
        "category": "identity",
    },
    "CIS-1.8": {
        "title": "Ensure IAM password policy requires numbers",
        "section": "1.8",
        "level": 1,
        "weight": 0.5,
        "category": "identity",
    },
    "CIS-1.9": {
        "title": "Ensure IAM password policy minimum length >= 14",
        "section": "1.9",
        "level": 1,
        "weight": 0.6,
        "category": "identity",
    },
    "CIS-1.10": {
        "title": "Ensure IAM password policy prevents reuse",
        "section": "1.10",
        "level": 1,
        "weight": 0.4,
        "category": "identity",
    },
    "CIS-1.11": {
        "title": "Ensure no root account access key exists",
        "section": "1.11",
        "level": 1,
        "weight": 1.0,
        "category": "identity",
    },
    "CIS-1.12": {
        "title": "Ensure MFA is enabled for root account",
        "section": "1.12",
        "level": 1,
        "weight": 1.0,
        "category": "identity",
    },
    "CIS-1.13": {
        "title": "Ensure IAM policies are not attached to users directly",
        "section": "1.13",
        "level": 1,
        "weight": 0.7,
        "category": "identity",
    },
    "CIS-1.14": {
        "title": "Ensure hardware MFA for root account",
        "section": "1.14",
        "level": 2,
        "weight": 0.6,
        "category": "identity",
    },

    # 2.x -- Storage
    "CIS-2.1.1": {
        "title": "Ensure S3 buckets deny HTTP requests",
        "section": "2.1.1",
        "level": 2,
        "weight": 0.8,
        "category": "storage",
    },
    "CIS-2.1.2": {
        "title": "Ensure S3 bucket versioning is enabled",
        "section": "2.1.2",
        "level": 1,
        "weight": 0.6,
        "category": "storage",
    },
    "CIS-2.1.3": {
        "title": "Ensure S3 default encryption is enabled",
        "section": "2.1.3",
        "level": 1,
        "weight": 0.8,
        "category": "storage",
    },
    "CIS-2.1.4": {
        "title": "Ensure S3 public access is blocked",
        "section": "2.1.4",
        "level": 1,
        "weight": 1.0,
        "category": "storage",
    },
    "CIS-2.1.5": {
        "title": "Ensure S3 bucket logging is enabled",
        "section": "2.1.5",
        "level": 1,
        "weight": 0.5,
        "category": "storage",
    },

    # 3.x -- Logging
    "CIS-3.1": {
        "title": "Ensure CloudTrail is enabled in all regions",
        "section": "3.1",
        "level": 1,
        "weight": 1.0,
        "category": "logging",
    },
    "CIS-3.2": {
        "title": "Ensure CloudTrail log file validation is enabled",
        "section": "3.2",
        "level": 2,
        "weight": 0.6,
        "category": "logging",
    },
    "CIS-3.3": {
        "title": "Ensure CloudTrail S3 bucket is not publicly accessible",
        "section": "3.3",
        "level": 1,
        "weight": 1.0,
        "category": "logging",
    },
    "CIS-3.4": {
        "title": "Ensure CloudTrail logs are encrypted with KMS",
        "section": "3.4",
        "level": 2,
        "weight": 0.7,
        "category": "logging",
    },

    # 4.x -- Networking
    "CIS-4.1": {
        "title": "Ensure no security group allows unrestricted SSH",
        "section": "4.1",
        "level": 1,
        "weight": 1.0,
        "category": "networking",
    },
    "CIS-4.2": {
        "title": "Ensure no security group allows unrestricted RDP",
        "section": "4.2",
        "level": 1,
        "weight": 1.0,
        "category": "networking",
    },
    "CIS-4.3": {
        "title": "Ensure default security group restricts all traffic",
        "section": "4.3",
        "level": 2,
        "weight": 0.7,
        "category": "networking",
    },
    "CIS-4.4": {
        "title": "Ensure VPC flow logging is enabled",
        "section": "4.4",
        "level": 2,
        "weight": 0.8,
        "category": "networking",
    },
    "CIS-4.5": {
        "title": "Ensure no security group allows unrestricted ingress to all ports",
        "section": "4.5",
        "level": 1,
        "weight": 1.0,
        "category": "networking",
    },
}


def get_cis_controls() -> dict[str, dict[str, Any]]:
    """Return all CIS controls."""
    return CIS_CONTROLS.copy()


def get_cis_control(rule_id: str) -> dict[str, Any] | None:
    """Get a specific CIS control by rule ID."""
    return CIS_CONTROLS.get(rule_id)


def calculate_cis_score(
    findings: list[Any],
    total_controls: int | None = None,
) -> float:
    """
    Calculate CIS compliance score.

    Score = weighted sum of passed controls / total weight * 100
    """
    if total_controls is None:
        total_controls = len(CIS_CONTROLS)

    # Find which rules failed
    failed_rules = {f.rule_id for f in findings if hasattr(f, "rule_id")}

    total_weight = 0.0
    passed_weight = 0.0

    for rule_id, control in CIS_CONTROLS.items():
        weight = control["weight"]
        total_weight += weight
        if rule_id not in failed_rules:
            passed_weight += weight

    if total_weight == 0:
        return 100.0

    return (passed_weight / total_weight) * 100.0


def get_cis_categories() -> dict[str, list[str]]:
    """Group CIS controls by category."""
    categories: dict[str, list[str]] = {}
    for rule_id, control in CIS_CONTROLS.items():
        cat = control["category"]
        if cat not in categories:
            categories[cat] = []
        categories[cat].append(rule_id)
    return categories
