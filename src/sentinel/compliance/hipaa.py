"""
HIPAA Security Rule compliance mapping and scoring.

Maps CIS findings to HIPAA Security Rule safeguards.
"""

from __future__ import annotations

from typing import Any

# HIPAA Security Rule safeguards mapped to CIS rules
HIPAA_SAFEGUARDS: dict[str, dict[str, Any]] = {
    # Administrative Safeguards (164.308)
    "164.308(a)(1)": {
        "title": "Security Management Process - Risk Analysis",
        "category": "administrative",
        "mapped_rules": ["CIS-GD-1", "CIS-CONFIG-1"],
        "weight": 1.0,
    },
    "164.308(a)(3)": {
        "title": "Workforce Security - Authorization/Supervision",
        "category": "administrative",
        "mapped_rules": [
            "CIS-1.1", "CIS-1.2", "CIS-1.11", "CIS-1.12",
            "CIS-1.13", "CIS-IAM-ADMIN-1",
        ],
        "weight": 1.0,
    },
    "164.308(a)(4)": {
        "title": "Information Access Management",
        "category": "administrative",
        "mapped_rules": [
            "CIS-1.13", "CIS-IAM-ADMIN-1", "CIS-IAM-INLINE-1",
        ],
        "weight": 1.0,
    },
    "164.308(a)(5)": {
        "title": "Security Awareness and Training",
        "category": "administrative",
        "mapped_rules": ["CIS-1.2", "CIS-1.12"],
        "weight": 0.8,
    },
    "164.308(a)(6)": {
        "title": "Security Incident Procedures",
        "category": "administrative",
        "mapped_rules": [
            "CIS-3.1", "CIS-MON-2", "CIS-MON-3", "CIS-GD-1",
        ],
        "weight": 1.0,
    },
    "164.308(a)(7)": {
        "title": "Contingency Plan",
        "category": "administrative",
        "mapped_rules": ["CIS-RDS-3", "CIS-RDS-4", "CIS-2.1.2"],
        "weight": 0.9,
    },

    # Physical Safeguards (164.310) -- mostly non-cloud, minimal mapping
    "164.310(d)(1)": {
        "title": "Device and Media Controls",
        "category": "physical",
        "mapped_rules": ["CIS-EC2-1", "CIS-RDS-2", "CIS-EFS-1"],
        "weight": 0.7,
    },

    # Technical Safeguards (164.312)
    "164.312(a)(1)": {
        "title": "Access Control",
        "category": "technical",
        "mapped_rules": [
            "CIS-1.1", "CIS-1.2", "CIS-1.3", "CIS-1.4",
            "CIS-1.5", "CIS-1.6", "CIS-1.7", "CIS-1.8", "CIS-1.9",
            "CIS-1.10", "CIS-1.11", "CIS-1.12", "CIS-1.13",
            "CIS-4.1", "CIS-4.2", "CIS-4.3", "CIS-4.5",
            "CIS-RDS-1", "CIS-2.1.4",
        ],
        "weight": 1.0,
    },
    "164.312(a)(2)(i)": {
        "title": "Unique User Identification",
        "category": "technical",
        "mapped_rules": ["CIS-1.1", "CIS-1.11", "CIS-1.12"],
        "weight": 0.9,
    },
    "164.312(a)(2)(iii)": {
        "title": "Automatic Logoff",
        "category": "technical",
        "mapped_rules": ["CIS-1.3"],
        "weight": 0.6,
    },
    "164.312(a)(2)(iv)": {
        "title": "Encryption and Decryption",
        "category": "technical",
        "mapped_rules": [
            "CIS-2.1.3", "CIS-3.4", "CIS-RDS-2",
            "CIS-EC2-1", "CIS-EFS-1", "CIS-KMS-1",
        ],
        "weight": 1.0,
    },
    "164.312(b)": {
        "title": "Audit Controls",
        "category": "technical",
        "mapped_rules": [
            "CIS-3.1", "CIS-3.2", "CIS-3.3", "CIS-3.4",
            "CIS-4.4", "CIS-2.1.5", "CIS-MON-1",
            "CIS-ELB-1",
        ],
        "weight": 1.0,
    },
    "164.312(c)(1)": {
        "title": "Integrity - Protect ePHI from alteration",
        "category": "technical",
        "mapped_rules": ["CIS-2.1.2", "CIS-3.2"],
        "weight": 0.8,
    },
    "164.312(d)": {
        "title": "Person or Entity Authentication",
        "category": "technical",
        "mapped_rules": [
            "CIS-1.2", "CIS-1.12", "CIS-1.14",
            "CIS-EC2-2",
        ],
        "weight": 1.0,
    },
    "164.312(e)(1)": {
        "title": "Transmission Security",
        "category": "technical",
        "mapped_rules": [
            "CIS-2.1.1", "CIS-ELB-2",
        ],
        "weight": 1.0,
    },
    "164.312(e)(2)(ii)": {
        "title": "Encryption of ePHI in transit",
        "category": "technical",
        "mapped_rules": ["CIS-2.1.1", "CIS-ELB-2"],
        "weight": 1.0,
    },
}


def calculate_hipaa_score(findings: list[Any]) -> float:
    """
    Calculate HIPAA compliance score.

    Based on how many mapped CIS rules pass/fail per safeguard.
    """
    failed_rules = {f.rule_id for f in findings if hasattr(f, "rule_id")}

    total_weight = 0.0
    passed_weight = 0.0

    for safeguard_id, safeguard in HIPAA_SAFEGUARDS.items():
        weight = safeguard["weight"]
        mapped = safeguard["mapped_rules"]
        total_weight += weight

        if not mapped:
            passed_weight += weight
            continue

        failed_count = sum(1 for r in mapped if r in failed_rules)
        pass_ratio = 1.0 - (failed_count / len(mapped)) if mapped else 1.0
        passed_weight += weight * pass_ratio

    if total_weight == 0:
        return 100.0

    return (passed_weight / total_weight) * 100.0


def get_hipaa_report(findings: list[Any]) -> dict[str, Any]:
    """Generate a detailed HIPAA compliance report."""
    failed_rules = {f.rule_id for f in findings if hasattr(f, "rule_id")}

    safeguard_results: dict[str, dict[str, Any]] = {}
    for safeguard_id, safeguard in HIPAA_SAFEGUARDS.items():
        mapped = safeguard["mapped_rules"]
        failed = [r for r in mapped if r in failed_rules]
        passed = [r for r in mapped if r not in failed_rules]

        safeguard_results[safeguard_id] = {
            "title": safeguard["title"],
            "category": safeguard["category"],
            "status": "COMPLIANT" if not failed else "NON-COMPLIANT",
            "passed_rules": passed,
            "failed_rules": failed,
            "pass_rate": len(passed) / len(mapped) * 100 if mapped else 100.0,
        }

    return {
        "overall_score": calculate_hipaa_score(findings),
        "safeguards": safeguard_results,
    }
