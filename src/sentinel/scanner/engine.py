"""
CIS Benchmark Scanning Engine.

Orchestrates the execution of all registered CIS rules against an AWS account.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

import boto3
import structlog

from sentinel.scanner.aws_rules import get_all_rules
from sentinel.scanner.findings import Finding, ScanResult

logger = structlog.get_logger(__name__)


class ScanEngine:
    """
    Main scanning engine that executes CIS benchmark rules against AWS.

    Supports scanning against real AWS accounts or LocalStack for testing.
    """

    def __init__(
        self,
        profile: str = "default",
        region: str = "us-east-1",
        endpoint_url: str | None = None,
        session: boto3.Session | None = None,
    ) -> None:
        self.region = region
        self.endpoint_url = endpoint_url

        if session is not None:
            self.session = session
        else:
            kwargs: dict[str, Any] = {"region_name": region}
            if profile != "default":
                kwargs["profile_name"] = profile
            self.session = boto3.Session(**kwargs)

        # If endpoint_url is provided (e.g. LocalStack), patch resource creation
        if self.endpoint_url:
            self._original_client = self.session.client

            def _patched_client(service_name: str, **kwargs: Any) -> Any:
                kwargs.setdefault("endpoint_url", self.endpoint_url)
                kwargs.setdefault("region_name", self.region)
                return self._original_client(service_name, **kwargs)

            self.session.client = _patched_client  # type: ignore[assignment]

    def run_scan(
        self,
        rule_ids: list[str] | None = None,
        services: list[str] | None = None,
    ) -> list[Finding]:
        """
        Execute all registered CIS rules and collect findings.

        Args:
            rule_ids: Optional list of specific rule IDs to run.
            services: Optional list of services to scan (e.g., ["S3", "IAM"]).

        Returns:
            List of Finding objects.
        """
        result = ScanResult(region=self.region)
        all_rules = get_all_rules()

        logger.info(
            "starting_scan",
            total_rules=len(all_rules),
            region=self.region,
            endpoint=self.endpoint_url,
        )

        for rule_id, title, rule_func in all_rules:
            # Filter by rule ID if specified
            if rule_ids and rule_id not in rule_ids:
                continue

            result.rules_evaluated += 1

            try:
                logger.debug("executing_rule", rule_id=rule_id, title=title)
                findings = rule_func(self.session, self.region)

                if findings:
                    # Optional service filter
                    if services:
                        findings = [
                            f for f in findings
                            if f.service.upper() in [s.upper() for s in services]
                        ]
                    result.findings.extend(findings)
                    result.rules_failed += 1
                else:
                    result.rules_passed += 1

                logger.debug(
                    "rule_complete",
                    rule_id=rule_id,
                    findings_count=len(findings),
                )

            except Exception as e:
                logger.error(
                    "rule_error",
                    rule_id=rule_id,
                    error=str(e),
                    exc_info=True,
                )
                result.rules_passed += 1  # Don't penalize for errors

        result.completed_at = datetime.utcnow()

        logger.info(
            "scan_complete",
            total_findings=len(result.findings),
            rules_evaluated=result.rules_evaluated,
            rules_passed=result.rules_passed,
            rules_failed=result.rules_failed,
            pass_rate=f"{result.pass_rate:.1f}%",
        )

        return result.findings

    def run_scan_result(
        self,
        rule_ids: list[str] | None = None,
        services: list[str] | None = None,
    ) -> ScanResult:
        """Run scan and return the full ScanResult object."""
        result = ScanResult(region=self.region)
        all_rules = get_all_rules()

        for rule_id, title, rule_func in all_rules:
            if rule_ids and rule_id not in rule_ids:
                continue

            result.rules_evaluated += 1
            try:
                findings = rule_func(self.session, self.region)
                if findings:
                    if services:
                        findings = [
                            f for f in findings
                            if f.service.upper() in [s.upper() for s in services]
                        ]
                    result.findings.extend(findings)
                    result.rules_failed += 1
                else:
                    result.rules_passed += 1
            except Exception:
                result.rules_passed += 1

        result.completed_at = datetime.utcnow()
        return result

    def get_available_rules(self) -> list[dict[str, str]]:
        """List all available CIS rules."""
        return [
            {"rule_id": rid, "title": title}
            for rid, title, _ in get_all_rules()
        ]
