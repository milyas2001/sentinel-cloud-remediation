"""
CloudTrail Temporal Context Analysis.

Analyzes CloudTrail event history to detect configuration drift,
anomalous changes, and temporal patterns in security-relevant API calls.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)

# Security-relevant API calls to monitor
SECURITY_EVENTS = {
    "iam": [
        "CreateUser", "DeleteUser", "CreateAccessKey", "DeleteAccessKey",
        "AttachUserPolicy", "DetachUserPolicy", "PutUserPolicy",
        "CreateRole", "AttachRolePolicy", "PutRolePolicy",
        "CreateLoginProfile", "UpdateLoginProfile",
        "DeactivateMFADevice", "DeleteVirtualMFADevice",
    ],
    "s3": [
        "PutBucketPolicy", "DeleteBucketPolicy", "PutBucketAcl",
        "PutBucketPublicAccessBlock", "DeleteBucketEncryption",
        "PutBucketVersioning",
    ],
    "ec2": [
        "AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress",
        "RevokeSecurityGroupIngress", "RevokeSecurityGroupEgress",
        "CreateSecurityGroup", "DeleteSecurityGroup",
        "ModifyInstanceAttribute", "RunInstances",
    ],
    "rds": [
        "ModifyDBInstance", "CreateDBInstance", "DeleteDBInstance",
        "ModifyDBCluster",
    ],
    "cloudtrail": [
        "StopLogging", "DeleteTrail", "UpdateTrail",
    ],
    "kms": [
        "DisableKey", "ScheduleKeyDeletion", "PutKeyPolicy",
    ],
    "lambda": [
        "AddPermission", "RemovePermission", "UpdateFunctionConfiguration",
    ],
}


@dataclass
class TemporalEvent:
    """A single CloudTrail event with temporal context."""
    event_time: datetime
    event_name: str
    event_source: str
    username: str
    source_ip: str
    user_agent: str
    resource_type: str
    resource_name: str
    error_code: str | None = None
    request_parameters: dict[str, Any] = field(default_factory=dict)
    is_anomalous: bool = False
    anomaly_reasons: list[str] = field(default_factory=list)


@dataclass
class DriftReport:
    """Report of detected configuration drift."""
    resource_id: str
    resource_type: str
    changes: list[TemporalEvent]
    drift_score: float = 0.0
    first_seen: datetime | None = None
    last_seen: datetime | None = None


class TemporalAnalyzer:
    """
    Analyzes CloudTrail events for temporal patterns, drift detection,
    and anomalous security changes.
    """

    def __init__(
        self,
        session: boto3.Session,
        region: str = "us-east-1",
        lookback_days: int = 90,
    ) -> None:
        self.session = session
        self.region = region
        self.lookback_days = lookback_days
        self.ct_client = session.client("cloudtrail", region_name=region)

    def analyze(self) -> dict[str, Any]:
        """
        Run full temporal analysis.

        Returns a dictionary with drift reports, anomalies, and statistics.
        """
        events = self._fetch_events()
        drift_reports = self._detect_drift(events)
        anomalies = self._detect_anomalies(events)
        hourly_distribution = self._compute_hourly_distribution(events)

        return {
            "total_events": len(events),
            "drift_reports": drift_reports,
            "anomalies": anomalies,
            "hourly_distribution": hourly_distribution,
            "high_risk_changes": self._identify_high_risk(events),
            "top_actors": self._top_actors(events),
        }

    def _fetch_events(self) -> list[TemporalEvent]:
        """Fetch security-relevant CloudTrail events."""
        events: list[TemporalEvent] = []
        start_time = datetime.now(timezone.utc) - timedelta(days=self.lookback_days)

        all_event_names: list[str] = []
        for service_events in SECURITY_EVENTS.values():
            all_event_names.extend(service_events)

        for event_name in all_event_names:
            try:
                response = self.ct_client.lookup_events(
                    LookupAttributes=[
                        {"AttributeKey": "EventName", "AttributeValue": event_name}
                    ],
                    StartTime=start_time,
                    MaxResults=50,
                )
                for event in response.get("Events", []):
                    import json
                    ct_event = json.loads(event.get("CloudTrailEvent", "{}"))
                    te = TemporalEvent(
                        event_time=event.get("EventTime", datetime.now(timezone.utc)),
                        event_name=event.get("EventName", ""),
                        event_source=ct_event.get("eventSource", ""),
                        username=event.get("Username", "unknown"),
                        source_ip=ct_event.get("sourceIPAddress", "unknown"),
                        user_agent=ct_event.get("userAgent", ""),
                        resource_type=self._infer_resource_type(event_name),
                        resource_name=self._extract_resource_name(ct_event),
                        error_code=ct_event.get("errorCode"),
                        request_parameters=ct_event.get("requestParameters", {}),
                    )
                    events.append(te)
            except ClientError as e:
                logger.debug("CloudTrail lookup error for %s: %s", event_name, e)
            except Exception as e:
                logger.debug("Error fetching events for %s: %s", event_name, e)

        events.sort(key=lambda e: e.event_time)
        return events

    def _detect_drift(self, events: list[TemporalEvent]) -> list[DriftReport]:
        """Detect configuration drift by grouping events by resource."""
        resource_events: dict[str, list[TemporalEvent]] = defaultdict(list)

        for event in events:
            key = f"{event.resource_type}:{event.resource_name}"
            resource_events[key].append(event)

        drift_reports: list[DriftReport] = []
        for resource_key, res_events in resource_events.items():
            if len(res_events) < 2:
                continue

            rtype, rname = resource_key.split(":", 1)
            report = DriftReport(
                resource_id=rname,
                resource_type=rtype,
                changes=res_events,
                first_seen=res_events[0].event_time,
                last_seen=res_events[-1].event_time,
            )

            # Score drift based on frequency and recency
            days_span = max(
                1,
                (res_events[-1].event_time - res_events[0].event_time).days,
            )
            report.drift_score = len(res_events) / days_span

            drift_reports.append(report)

        drift_reports.sort(key=lambda d: d.drift_score, reverse=True)
        return drift_reports

    def _detect_anomalies(self, events: list[TemporalEvent]) -> list[TemporalEvent]:
        """Flag anomalous events based on heuristics."""
        anomalies: list[TemporalEvent] = []

        # Build baselines per user
        user_hours: dict[str, list[int]] = defaultdict(list)
        user_ips: dict[str, set[str]] = defaultdict(set)
        for event in events:
            user_hours[event.username].append(event.event_time.hour)
            user_ips[event.username].add(event.source_ip)

        for event in events:
            reasons: list[str] = []

            # Off-hours activity (outside 6 AM - 10 PM)
            hour = event.event_time.hour
            if hour < 6 or hour > 22:
                reasons.append(f"Off-hours activity at {hour}:00 UTC")

            # High-risk events
            high_risk_events = {
                "StopLogging", "DeleteTrail", "DisableKey",
                "ScheduleKeyDeletion", "DeactivateMFADevice",
                "DeleteBucketPolicy", "DeleteBucketEncryption",
            }
            if event.event_name in high_risk_events:
                reasons.append(f"High-risk API call: {event.event_name}")

            # Failed operations (potential probing)
            if event.error_code:
                reasons.append(f"Failed operation: {event.error_code}")

            # New source IP for user
            known_ips = user_ips.get(event.username, set())
            if len(known_ips) > 3:
                reasons.append(f"User connects from {len(known_ips)} different IPs")

            # Console/CLI user agent anomalies
            if "console" in event.user_agent.lower() and event.event_name in {
                "AuthorizeSecurityGroupIngress", "PutBucketPolicy",
            }:
                reasons.append("Manual console change for automated-usually resource")

            if reasons:
                event.is_anomalous = True
                event.anomaly_reasons = reasons
                anomalies.append(event)

        return anomalies

    def _compute_hourly_distribution(
        self, events: list[TemporalEvent]
    ) -> dict[int, int]:
        """Compute hourly event distribution."""
        dist: dict[int, int] = defaultdict(int)
        for event in events:
            dist[event.event_time.hour] += 1
        return dict(dist)

    def _identify_high_risk(self, events: list[TemporalEvent]) -> list[TemporalEvent]:
        """Identify highest-risk changes."""
        high_risk_names = {
            "StopLogging", "DeleteTrail", "DisableKey",
            "ScheduleKeyDeletion", "DeactivateMFADevice",
            "DeleteBucketPolicy", "DeleteBucketEncryption",
            "PutBucketPublicAccessBlock",
        }
        return [e for e in events if e.event_name in high_risk_names]

    def _top_actors(self, events: list[TemporalEvent]) -> list[tuple[str, int]]:
        """Return top actors by event count."""
        actor_counts: dict[str, int] = defaultdict(int)
        for event in events:
            actor_counts[event.username] += 1
        sorted_actors = sorted(actor_counts.items(), key=lambda x: x[1], reverse=True)
        return sorted_actors[:10]

    @staticmethod
    def _infer_resource_type(event_name: str) -> str:
        """Infer AWS resource type from event name."""
        mappings = {
            "SecurityGroup": "AWS::EC2::SecurityGroup",
            "User": "AWS::IAM::User",
            "Role": "AWS::IAM::Role",
            "Bucket": "AWS::S3::Bucket",
            "DBInstance": "AWS::RDS::DBInstance",
            "Trail": "AWS::CloudTrail::Trail",
            "Key": "AWS::KMS::Key",
            "Instance": "AWS::EC2::Instance",
            "Function": "AWS::Lambda::Function",
        }
        for keyword, resource_type in mappings.items():
            if keyword.lower() in event_name.lower():
                return resource_type
        return "AWS::Unknown"

    @staticmethod
    def _extract_resource_name(ct_event: dict[str, Any]) -> str:
        """Extract resource name from CloudTrail event."""
        params = ct_event.get("requestParameters", {})
        if not params:
            return "unknown"

        # Try common parameter names
        for key in [
            "userName", "roleName", "bucketName", "groupId",
            "dBInstanceIdentifier", "trailName", "keyId",
            "functionName", "instanceId",
        ]:
            if key in params:
                return str(params[key])

        return "unknown"
