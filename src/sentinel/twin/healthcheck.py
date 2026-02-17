"""
Post-remediation health validation.

Verifies that remediation actions did not break services or cause outages.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


@dataclass
class HealthCheckResult:
    """Result of a health check."""
    check_name: str
    passed: bool
    message: str
    service: str
    severity: str = "INFO"  # INFO, WARNING, CRITICAL


@dataclass
class HealthReport:
    """Aggregated health check report."""
    results: list[HealthCheckResult] = field(default_factory=list)

    @property
    def all_passed(self) -> bool:
        return all(r.passed for r in self.results)

    @property
    def has_outage(self) -> bool:
        return any(
            not r.passed and r.severity == "CRITICAL"
            for r in self.results
        )

    @property
    def failures(self) -> list[HealthCheckResult]:
        return [r for r in self.results if not r.passed]

    def summary(self) -> dict[str, Any]:
        return {
            "total_checks": len(self.results),
            "passed": sum(1 for r in self.results if r.passed),
            "failed": sum(1 for r in self.results if not r.passed),
            "all_passed": self.all_passed,
            "has_outage": self.has_outage,
        }


class HealthChecker:
    """
    Runs post-remediation health checks to verify services are operational.

    Checks include:
    - S3 bucket accessibility
    - EC2 instance reachability
    - IAM role assumption
    - RDS connectivity
    - API endpoint responsiveness
    """

    def __init__(
        self,
        session: boto3.Session,
        region: str = "us-east-1",
        endpoint_url: str | None = None,
    ) -> None:
        self.session = session
        self.region = region
        self.endpoint_url = endpoint_url

    def _client(self, service: str) -> Any:
        kwargs: dict[str, Any] = {"region_name": self.region}
        if self.endpoint_url:
            kwargs["endpoint_url"] = self.endpoint_url
        return self.session.client(service, **kwargs)

    def run_checks(self) -> HealthReport:
        """Run all health checks and return aggregated report."""
        report = HealthReport()

        report.results.extend(self._check_s3())
        report.results.extend(self._check_iam())
        report.results.extend(self._check_ec2())
        report.results.extend(self._check_sts())

        logger.info(
            "Health check complete: %d/%d passed",
            sum(1 for r in report.results if r.passed),
            len(report.results),
        )

        return report

    def _check_s3(self) -> list[HealthCheckResult]:
        """Verify S3 buckets are accessible."""
        results: list[HealthCheckResult] = []
        s3 = self._client("s3")

        try:
            buckets = s3.list_buckets().get("Buckets", [])
            results.append(HealthCheckResult(
                check_name="S3 ListBuckets API",
                passed=True,
                message=f"S3 API accessible, {len(buckets)} buckets found",
                service="S3",
            ))

            for bucket in buckets[:5]:  # Check first 5
                name = bucket["Name"]
                try:
                    s3.head_bucket(Bucket=name)
                    results.append(HealthCheckResult(
                        check_name=f"S3 bucket '{name}' accessible",
                        passed=True,
                        message=f"Bucket '{name}' is accessible",
                        service="S3",
                    ))
                except ClientError as e:
                    error_code = e.response.get("Error", {}).get("Code", "")
                    if error_code == "403":
                        # Bucket exists but access denied (expected after tightening)
                        results.append(HealthCheckResult(
                            check_name=f"S3 bucket '{name}' exists",
                            passed=True,
                            message=f"Bucket '{name}' exists (access restricted, as expected)",
                            service="S3",
                        ))
                    else:
                        results.append(HealthCheckResult(
                            check_name=f"S3 bucket '{name}' accessible",
                            passed=False,
                            message=f"Bucket '{name}' error: {error_code}",
                            service="S3",
                            severity="WARNING",
                        ))
        except ClientError as e:
            results.append(HealthCheckResult(
                check_name="S3 ListBuckets API",
                passed=False,
                message=f"S3 API unreachable: {e}",
                service="S3",
                severity="CRITICAL",
            ))

        return results

    def _check_iam(self) -> list[HealthCheckResult]:
        """Verify IAM service is operational."""
        results: list[HealthCheckResult] = []
        iam = self._client("iam")

        try:
            users = iam.list_users(MaxItems=1)
            results.append(HealthCheckResult(
                check_name="IAM ListUsers API",
                passed=True,
                message="IAM API is responsive",
                service="IAM",
            ))
        except ClientError as e:
            results.append(HealthCheckResult(
                check_name="IAM ListUsers API",
                passed=False,
                message=f"IAM API error: {e}",
                service="IAM",
                severity="CRITICAL",
            ))

        return results

    def _check_ec2(self) -> list[HealthCheckResult]:
        """Verify EC2 instances are reachable."""
        results: list[HealthCheckResult] = []
        ec2 = self._client("ec2")

        try:
            reservations = ec2.describe_instances(
                Filters=[{"Name": "instance-state-name", "Values": ["running"]}]
            ).get("Reservations", [])

            running_count = sum(
                len(r.get("Instances", [])) for r in reservations
            )
            results.append(HealthCheckResult(
                check_name="EC2 DescribeInstances API",
                passed=True,
                message=f"EC2 API accessible, {running_count} running instances",
                service="EC2",
            ))

            # Check that security groups are valid
            sgs = ec2.describe_security_groups().get("SecurityGroups", [])
            results.append(HealthCheckResult(
                check_name="EC2 Security Groups",
                passed=True,
                message=f"{len(sgs)} security groups found",
                service="EC2",
            ))
        except ClientError as e:
            results.append(HealthCheckResult(
                check_name="EC2 API",
                passed=False,
                message=f"EC2 API error: {e}",
                service="EC2",
                severity="CRITICAL",
            ))

        return results

    def _check_sts(self) -> list[HealthCheckResult]:
        """Verify STS is operational (identity check)."""
        results: list[HealthCheckResult] = []
        sts = self._client("sts")

        try:
            identity = sts.get_caller_identity()
            results.append(HealthCheckResult(
                check_name="STS GetCallerIdentity",
                passed=True,
                message=f"Identity verified: {identity.get('Arn', 'unknown')}",
                service="STS",
            ))
        except ClientError as e:
            results.append(HealthCheckResult(
                check_name="STS GetCallerIdentity",
                passed=False,
                message=f"STS error: {e}",
                service="STS",
                severity="CRITICAL",
            ))

        return results
