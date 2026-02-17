"""
Action space for the Cloud Security RL environment.

Actions map to concrete AWS API calls for security remediation.
Each action is parameterized by a finding index and a remediation type.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


class ActionType(IntEnum):
    """Enumeration of all possible remediation action types."""
    NOOP = 0

    # Security Group actions
    RESTRICT_SG_SSH = 1
    RESTRICT_SG_RDP = 2
    RESTRICT_SG_ALL = 3

    # S3 actions
    ENABLE_S3_ENCRYPTION = 4
    ENABLE_S3_VERSIONING = 5
    BLOCK_S3_PUBLIC_ACCESS = 6
    ADD_S3_HTTPS_POLICY = 7
    ENABLE_S3_LOGGING = 8

    # IAM actions
    DISABLE_ACCESS_KEY = 9
    DETACH_USER_POLICY = 10
    ENABLE_PASSWORD_POLICY = 11

    # EC2 actions
    ENFORCE_IMDSV2 = 12
    ENCRYPT_EBS = 13

    # RDS actions
    DISABLE_RDS_PUBLIC = 14
    ENABLE_RDS_BACKUP = 15

    # CloudTrail actions
    ENABLE_CLOUDTRAIL = 16
    ENABLE_TRAIL_ENCRYPTION = 17
    ENABLE_LOG_VALIDATION = 18

    # VPC actions
    ENABLE_VPC_FLOW_LOGS = 19
    RESTRICT_DEFAULT_SG = 20

    # KMS actions
    ENABLE_KEY_ROTATION = 21

    # Monitoring actions
    SET_LOG_RETENTION = 22
    CREATE_METRIC_FILTER = 23

    # Lambda actions
    RESTRICT_LAMBDA_POLICY = 24

    # Skip (intentionally skip a finding)
    SKIP_FINDING = 25


# Total number of actions
NUM_ACTIONS = len(ActionType)

# Mapping from action type to human-readable description
ACTION_DESCRIPTIONS: dict[int, str] = {
    ActionType.NOOP: "No operation",
    ActionType.RESTRICT_SG_SSH: "Remove SSH 0.0.0.0/0 from security group",
    ActionType.RESTRICT_SG_RDP: "Remove RDP 0.0.0.0/0 from security group",
    ActionType.RESTRICT_SG_ALL: "Remove all-traffic 0.0.0.0/0 from security group",
    ActionType.ENABLE_S3_ENCRYPTION: "Enable AES-256 default encryption on S3 bucket",
    ActionType.ENABLE_S3_VERSIONING: "Enable versioning on S3 bucket",
    ActionType.BLOCK_S3_PUBLIC_ACCESS: "Block all public access on S3 bucket",
    ActionType.ADD_S3_HTTPS_POLICY: "Add deny-HTTP bucket policy to S3 bucket",
    ActionType.ENABLE_S3_LOGGING: "Enable server access logging on S3 bucket",
    ActionType.DISABLE_ACCESS_KEY: "Deactivate stale IAM access key",
    ActionType.DETACH_USER_POLICY: "Detach directly-attached IAM user policy",
    ActionType.ENABLE_PASSWORD_POLICY: "Set strong IAM password policy",
    ActionType.ENFORCE_IMDSV2: "Enforce IMDSv2 on EC2 instance",
    ActionType.ENCRYPT_EBS: "Tag EBS volume for encryption migration",
    ActionType.DISABLE_RDS_PUBLIC: "Disable public access on RDS instance",
    ActionType.ENABLE_RDS_BACKUP: "Set RDS backup retention to 7 days",
    ActionType.ENABLE_CLOUDTRAIL: "Create multi-region CloudTrail trail",
    ActionType.ENABLE_TRAIL_ENCRYPTION: "Enable KMS encryption for CloudTrail",
    ActionType.ENABLE_LOG_VALIDATION: "Enable log file validation for CloudTrail",
    ActionType.ENABLE_VPC_FLOW_LOGS: "Enable VPC flow logging",
    ActionType.RESTRICT_DEFAULT_SG: "Remove rules from default security group",
    ActionType.ENABLE_KEY_ROTATION: "Enable automatic rotation for KMS key",
    ActionType.SET_LOG_RETENTION: "Set CloudWatch log group retention to 90 days",
    ActionType.CREATE_METRIC_FILTER: "Create CloudWatch metric filter for security events",
    ActionType.RESTRICT_LAMBDA_POLICY: "Restrict Lambda resource policy",
    ActionType.SKIP_FINDING: "Skip this finding (no action)",
}


@dataclass
class ActionResult:
    """Result of executing an action."""
    success: bool
    action_type: ActionType
    finding_index: int
    description: str
    error: str | None = None
    changes_made: dict[str, Any] | None = None


class ActionExecutor:
    """
    Executes remediation actions against AWS (or LocalStack).

    Each method corresponds to an ActionType and makes the actual
    AWS API calls to remediate the finding.
    """

    def __init__(self, session: boto3.Session, region: str = "us-east-1") -> None:
        self.session = session
        self.region = region

    def execute(
        self, action_type: ActionType, finding: Any, finding_index: int
    ) -> ActionResult:
        """Execute a remediation action for a given finding."""
        if action_type == ActionType.NOOP or action_type == ActionType.SKIP_FINDING:
            return ActionResult(
                success=True,
                action_type=action_type,
                finding_index=finding_index,
                description=ACTION_DESCRIPTIONS[action_type],
            )

        handler = self._get_handler(action_type)
        if handler is None:
            return ActionResult(
                success=False,
                action_type=action_type,
                finding_index=finding_index,
                description=f"No handler for action {action_type.name}",
                error="No handler registered",
            )

        try:
            changes = handler(finding)
            return ActionResult(
                success=True,
                action_type=action_type,
                finding_index=finding_index,
                description=ACTION_DESCRIPTIONS.get(action_type, "Unknown action"),
                changes_made=changes,
            )
        except ClientError as e:
            return ActionResult(
                success=False,
                action_type=action_type,
                finding_index=finding_index,
                description=ACTION_DESCRIPTIONS.get(action_type, "Unknown action"),
                error=str(e),
            )
        except Exception as e:
            logger.error("Action execution error: %s", e, exc_info=True)
            return ActionResult(
                success=False,
                action_type=action_type,
                finding_index=finding_index,
                description=ACTION_DESCRIPTIONS.get(action_type, "Unknown action"),
                error=str(e),
            )

    def _get_handler(self, action_type: ActionType) -> Any:
        """Map action type to handler method."""
        handlers = {
            ActionType.RESTRICT_SG_SSH: self._restrict_sg_port,
            ActionType.RESTRICT_SG_RDP: self._restrict_sg_port,
            ActionType.RESTRICT_SG_ALL: self._restrict_sg_all,
            ActionType.ENABLE_S3_ENCRYPTION: self._enable_s3_encryption,
            ActionType.ENABLE_S3_VERSIONING: self._enable_s3_versioning,
            ActionType.BLOCK_S3_PUBLIC_ACCESS: self._block_s3_public,
            ActionType.ADD_S3_HTTPS_POLICY: self._add_s3_https_policy,
            ActionType.DISABLE_ACCESS_KEY: self._disable_access_key,
            ActionType.ENABLE_PASSWORD_POLICY: self._set_password_policy,
            ActionType.ENFORCE_IMDSV2: self._enforce_imdsv2,
            ActionType.DISABLE_RDS_PUBLIC: self._disable_rds_public,
            ActionType.ENABLE_KEY_ROTATION: self._enable_kms_rotation,
            ActionType.ENABLE_VPC_FLOW_LOGS: self._enable_vpc_flow_logs,
            ActionType.SET_LOG_RETENTION: self._set_log_retention,
            ActionType.ENABLE_CLOUDTRAIL: self._enable_cloudtrail,
        }
        return handlers.get(action_type)

    def _restrict_sg_port(self, finding: Any) -> dict[str, Any]:
        """Revoke open port access from security group."""
        ec2 = self.session.client("ec2", region_name=self.region)
        group_id = finding.resource_id
        params = finding.remediation.parameters if finding.remediation else {}
        from_port = params.get("FromPort", 22)
        to_port = params.get("ToPort", 22)

        ec2.revoke_security_group_ingress(
            GroupId=group_id,
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": from_port,
                "ToPort": to_port,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        )
        return {"GroupId": group_id, "port": from_port, "removed_cidr": "0.0.0.0/0"}

    def _restrict_sg_all(self, finding: Any) -> dict[str, Any]:
        """Revoke all-traffic ingress from security group."""
        ec2 = self.session.client("ec2", region_name=self.region)
        group_id = finding.resource_id

        ec2.revoke_security_group_ingress(
            GroupId=group_id,
            IpPermissions=[{
                "IpProtocol": "-1",
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        )
        return {"GroupId": group_id, "removed": "all-traffic 0.0.0.0/0"}

    def _enable_s3_encryption(self, finding: Any) -> dict[str, Any]:
        """Enable default AES-256 encryption on S3 bucket."""
        s3 = self.session.client("s3", region_name=self.region)
        bucket = finding.resource_id

        s3.put_bucket_encryption(
            Bucket=bucket,
            ServerSideEncryptionConfiguration={
                "Rules": [{
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "AES256",
                    }
                }]
            },
        )
        return {"Bucket": bucket, "encryption": "AES256"}

    def _enable_s3_versioning(self, finding: Any) -> dict[str, Any]:
        """Enable versioning on S3 bucket."""
        s3 = self.session.client("s3", region_name=self.region)
        bucket = finding.resource_id

        s3.put_bucket_versioning(
            Bucket=bucket,
            VersioningConfiguration={"Status": "Enabled"},
        )
        return {"Bucket": bucket, "versioning": "Enabled"}

    def _block_s3_public(self, finding: Any) -> dict[str, Any]:
        """Block all public access to S3 bucket."""
        s3 = self.session.client("s3", region_name=self.region)
        bucket = finding.resource_id

        s3.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        return {"Bucket": bucket, "public_access": "blocked"}

    def _add_s3_https_policy(self, finding: Any) -> dict[str, Any]:
        """Add a bucket policy to deny HTTP (non-TLS) requests."""
        import json
        s3 = self.session.client("s3", region_name=self.region)
        bucket = finding.resource_id

        policy = {
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "DenyNonHTTPS",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [
                    f"arn:aws:s3:::{bucket}",
                    f"arn:aws:s3:::{bucket}/*",
                ],
                "Condition": {
                    "Bool": {"aws:SecureTransport": "false"}
                },
            }],
        }
        s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
        return {"Bucket": bucket, "policy": "deny-http"}

    def _disable_access_key(self, finding: Any) -> dict[str, Any]:
        """Deactivate an IAM access key."""
        iam = self.session.client("iam", region_name=self.region)
        params = finding.remediation.parameters if finding.remediation else {}
        key_id = params.get("AccessKeyId", finding.resource_id)
        username = params.get("UserName", "unknown")

        iam.update_access_key(
            AccessKeyId=key_id,
            Status="Inactive",
            UserName=username,
        )
        return {"AccessKeyId": key_id, "UserName": username, "Status": "Inactive"}

    def _set_password_policy(self, finding: Any) -> dict[str, Any]:
        """Set a strong IAM password policy."""
        iam = self.session.client("iam", region_name=self.region)
        iam.update_account_password_policy(
            MinimumPasswordLength=14,
            RequireSymbols=True,
            RequireNumbers=True,
            RequireUppercaseCharacters=True,
            RequireLowercaseCharacters=True,
            AllowUsersToChangePassword=True,
            MaxPasswordAge=90,
            PasswordReusePrevention=24,
        )
        return {"policy": "strong_password_policy"}

    def _enforce_imdsv2(self, finding: Any) -> dict[str, Any]:
        """Enforce IMDSv2 on EC2 instance."""
        ec2 = self.session.client("ec2", region_name=self.region)
        instance_id = finding.resource_id

        ec2.modify_instance_metadata_options(
            InstanceId=instance_id,
            HttpTokens="required",
            HttpEndpoint="enabled",
        )
        return {"InstanceId": instance_id, "HttpTokens": "required"}

    def _disable_rds_public(self, finding: Any) -> dict[str, Any]:
        """Disable public access for RDS instance."""
        rds = self.session.client("rds", region_name=self.region)
        db_id = finding.resource_id

        rds.modify_db_instance(
            DBInstanceIdentifier=db_id,
            PubliclyAccessible=False,
            ApplyImmediately=True,
        )
        return {"DBInstanceIdentifier": db_id, "PubliclyAccessible": False}

    def _enable_kms_rotation(self, finding: Any) -> dict[str, Any]:
        """Enable automatic key rotation for KMS key."""
        kms = self.session.client("kms", region_name=self.region)
        key_id = finding.resource_id

        kms.enable_key_rotation(KeyId=key_id)
        return {"KeyId": key_id, "rotation": "enabled"}

    def _enable_vpc_flow_logs(self, finding: Any) -> dict[str, Any]:
        """Enable VPC flow logs."""
        ec2 = self.session.client("ec2", region_name=self.region)
        vpc_id = finding.resource_id

        ec2.create_flow_logs(
            ResourceIds=[vpc_id],
            ResourceType="VPC",
            TrafficType="ALL",
            LogDestinationType="cloud-watch-logs",
            LogGroupName=f"/sentinel/vpc-flow-logs/{vpc_id}",
        )
        return {"VpcId": vpc_id, "flow_logs": "enabled"}

    def _set_log_retention(self, finding: Any) -> dict[str, Any]:
        """Set CloudWatch log group retention to 90 days."""
        logs = self.session.client("logs", region_name=self.region)
        log_group = finding.resource_id

        logs.put_retention_policy(
            logGroupName=log_group,
            retentionInDays=90,
        )
        return {"logGroupName": log_group, "retention": 90}

    def _enable_cloudtrail(self, finding: Any) -> dict[str, Any]:
        """Create a multi-region CloudTrail trail."""
        ct = self.session.client("cloudtrail", region_name=self.region)
        s3 = self.session.client("s3", region_name=self.region)

        bucket_name = "sentinel-cloudtrail-logs"
        try:
            s3.create_bucket(Bucket=bucket_name)
        except ClientError:
            pass

        ct.create_trail(
            Name="sentinel-multi-region-trail",
            S3BucketName=bucket_name,
            IsMultiRegionTrail=True,
            EnableLogFileValidation=True,
        )
        ct.start_logging(Name="sentinel-multi-region-trail")
        return {"trail": "sentinel-multi-region-trail", "multi_region": True}


def get_action_for_finding(finding: Any) -> ActionType:
    """Suggest the most appropriate action type for a given finding."""
    rule_to_action: dict[str, ActionType] = {
        "CIS-4.1": ActionType.RESTRICT_SG_SSH,
        "CIS-4.2": ActionType.RESTRICT_SG_RDP,
        "CIS-4.5": ActionType.RESTRICT_SG_ALL,
        "CIS-2.1.1": ActionType.ADD_S3_HTTPS_POLICY,
        "CIS-2.1.2": ActionType.ENABLE_S3_VERSIONING,
        "CIS-2.1.3": ActionType.ENABLE_S3_ENCRYPTION,
        "CIS-2.1.4": ActionType.BLOCK_S3_PUBLIC_ACCESS,
        "CIS-2.1.5": ActionType.ENABLE_S3_LOGGING,
        "CIS-1.3": ActionType.DISABLE_ACCESS_KEY,
        "CIS-1.4": ActionType.DISABLE_ACCESS_KEY,
        "CIS-1.5": ActionType.ENABLE_PASSWORD_POLICY,
        "CIS-1.6": ActionType.ENABLE_PASSWORD_POLICY,
        "CIS-1.7": ActionType.ENABLE_PASSWORD_POLICY,
        "CIS-1.8": ActionType.ENABLE_PASSWORD_POLICY,
        "CIS-1.9": ActionType.ENABLE_PASSWORD_POLICY,
        "CIS-1.10": ActionType.ENABLE_PASSWORD_POLICY,
        "CIS-1.13": ActionType.DETACH_USER_POLICY,
        "CIS-EC2-2": ActionType.ENFORCE_IMDSV2,
        "CIS-EC2-1": ActionType.ENCRYPT_EBS,
        "CIS-RDS-1": ActionType.DISABLE_RDS_PUBLIC,
        "CIS-RDS-3": ActionType.ENABLE_RDS_BACKUP,
        "CIS-3.1": ActionType.ENABLE_CLOUDTRAIL,
        "CIS-3.2": ActionType.ENABLE_LOG_VALIDATION,
        "CIS-3.4": ActionType.ENABLE_TRAIL_ENCRYPTION,
        "CIS-4.3": ActionType.RESTRICT_DEFAULT_SG,
        "CIS-4.4": ActionType.ENABLE_VPC_FLOW_LOGS,
        "CIS-KMS-1": ActionType.ENABLE_KEY_ROTATION,
        "CIS-MON-1": ActionType.SET_LOG_RETENTION,
        "CIS-MON-2": ActionType.CREATE_METRIC_FILTER,
        "CIS-MON-3": ActionType.CREATE_METRIC_FILTER,
        "CIS-LAMBDA-1": ActionType.RESTRICT_LAMBDA_POLICY,
    }
    return rule_to_action.get(finding.rule_id, ActionType.SKIP_FINDING)
