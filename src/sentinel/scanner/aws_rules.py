"""
AWS CIS Benchmark Rules -- 50+ real check implementations.

Each rule function receives a boto3 session and returns a list of Finding objects.
Rules cover: S3, IAM, EC2, RDS, CloudTrail, VPC, Lambda, KMS, SNS, CloudWatch,
Config, ELB, EFS, GuardDuty, and more.
"""

from __future__ import annotations

import logging
from typing import Any, Callable

import boto3
from botocore.exceptions import ClientError

from sentinel.scanner.findings import (
    Finding,
    RemediationAction,
    RemediationDifficulty,
    Severity,
)

logger = logging.getLogger(__name__)

RuleFunc = Callable[[boto3.Session, str], list[Finding]]

# Registry of all CIS rules
_RULE_REGISTRY: list[tuple[str, str, RuleFunc]] = []


def cis_rule(rule_id: str, title: str) -> Callable[[RuleFunc], RuleFunc]:
    """Decorator to register a CIS benchmark rule."""
    def decorator(func: RuleFunc) -> RuleFunc:
        _RULE_REGISTRY.append((rule_id, title, func))
        return func
    return decorator


def get_all_rules() -> list[tuple[str, str, RuleFunc]]:
    """Return all registered CIS rules."""
    return list(_RULE_REGISTRY)


def _safe_call(func: Callable, *args: Any, default: Any = None, **kwargs: Any) -> Any:
    """Safely call an AWS API, returning default on client errors."""
    try:
        return func(*args, **kwargs)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code in ("AccessDenied", "UnauthorizedAccess", "AccessDeniedException"):
            logger.warning("Access denied for %s: %s", func.__name__, e)
        else:
            logger.debug("ClientError in %s: %s", func.__name__, e)
        return default
    except Exception as e:
        logger.debug("Error in %s: %s", func.__name__, e)
        return default


# ============================================================================
# IAM Rules (CIS 1.x)
# ============================================================================

@cis_rule("CIS-1.1", "Avoid the use of root account")
def check_root_account_usage(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 1.1 -- Check that root account is not used for everyday tasks."""
    findings: list[Finding] = []
    iam = session.client("iam", region_name=region)
    summary = _safe_call(iam.get_account_summary, default={})
    if not summary:
        return findings
    data = summary.get("SummaryMap", {})
    if data.get("AccountAccessKeysPresent", 0) > 0:
        findings.append(Finding(
            rule_id="CIS-1.1",
            title="Root account has active access keys",
            description="The root account should not have active access keys. "
                        "Root access keys provide unrestricted access to all resources.",
            severity=Severity.CRITICAL.value,
            service="IAM",
            resource_type="AWS::IAM::Root",
            resource_id="root",
            cis_section="1.1",
            compliance_frameworks=["CIS", "SOC2", "HIPAA"],
            remediation=RemediationAction(
                action_id="delete_root_access_keys",
                description="Delete root account access keys",
                service="IAM",
                api_call="iam:DeleteAccessKey",
                difficulty=RemediationDifficulty.EASY,
                reversible=False,
            ),
        ))
    return findings


@cis_rule("CIS-1.2", "Ensure MFA is enabled for all IAM users with console access")
def check_iam_mfa(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 1.2 -- All IAM users with console access should have MFA enabled."""
    findings: list[Finding] = []
    iam = session.client("iam", region_name=region)
    users = _safe_call(iam.list_users, default={})
    if not users:
        return findings

    for user in users.get("Users", []):
        username = user["UserName"]
        login_profile = _safe_call(iam.get_login_profile, UserName=username, default=None)
        if login_profile is None:
            continue
        mfa_devices = _safe_call(iam.list_mfa_devices, UserName=username, default={})
        if not mfa_devices or not mfa_devices.get("MFADevices"):
            findings.append(Finding(
                rule_id="CIS-1.2",
                title=f"MFA not enabled for IAM user: {username}",
                description=f"IAM user '{username}' has console access but no MFA device configured.",
                severity=Severity.HIGH.value,
                service="IAM",
                resource_type="AWS::IAM::User",
                resource_id=username,
                resource_arn=user.get("Arn"),
                cis_section="1.2",
                compliance_frameworks=["CIS", "SOC2", "HIPAA"],
                remediation=RemediationAction(
                    action_id="enable_mfa",
                    description=f"Enable MFA for user {username}",
                    service="IAM",
                    api_call="iam:EnableMFADevice",
                    difficulty=RemediationDifficulty.EASY,
                ),
            ))
    return findings


@cis_rule("CIS-1.3", "Ensure credentials unused for 90 days are disabled")
def check_unused_credentials(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 1.3 -- Disable credentials not used for 90+ days."""
    findings: list[Finding] = []
    iam = session.client("iam", region_name=region)
    from datetime import datetime, timedelta, timezone
    threshold = datetime.now(timezone.utc) - timedelta(days=90)

    users = _safe_call(iam.list_users, default={})
    if not users:
        return findings

    for user in users.get("Users", []):
        username = user["UserName"]
        keys = _safe_call(iam.list_access_keys, UserName=username, default={})
        for key_meta in (keys or {}).get("AccessKeyMetadata", []):
            if key_meta["Status"] != "Active":
                continue
            key_id = key_meta["AccessKeyId"]
            last_used = _safe_call(
                iam.get_access_key_last_used, AccessKeyId=key_id, default={}
            )
            lu_info = (last_used or {}).get("AccessKeyLastUsed", {})
            last_date = lu_info.get("LastUsedDate")
            if last_date and last_date < threshold:
                findings.append(Finding(
                    rule_id="CIS-1.3",
                    title=f"Stale access key for user: {username}",
                    description=f"Access key {key_id} for user '{username}' has not been "
                                f"used since {last_date.isoformat()}.",
                    severity=Severity.MEDIUM.value,
                    service="IAM",
                    resource_type="AWS::IAM::AccessKey",
                    resource_id=key_id,
                    cis_section="1.3",
                    compliance_frameworks=["CIS", "SOC2"],
                    remediation=RemediationAction(
                        action_id="disable_access_key",
                        description=f"Deactivate access key {key_id}",
                        service="IAM",
                        api_call="iam:UpdateAccessKey",
                        parameters={"AccessKeyId": key_id, "Status": "Inactive", "UserName": username},
                        difficulty=RemediationDifficulty.EASY,
                    ),
                ))
    return findings


@cis_rule("CIS-1.4", "Ensure access keys are rotated every 90 days")
def check_access_key_rotation(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 1.4 -- Access keys should be rotated within 90 days."""
    findings: list[Finding] = []
    iam = session.client("iam", region_name=region)
    from datetime import datetime, timedelta, timezone
    threshold = datetime.now(timezone.utc) - timedelta(days=90)

    users = _safe_call(iam.list_users, default={})
    for user in (users or {}).get("Users", []):
        username = user["UserName"]
        keys = _safe_call(iam.list_access_keys, UserName=username, default={})
        for key_meta in (keys or {}).get("AccessKeyMetadata", []):
            if key_meta["Status"] != "Active":
                continue
            created = key_meta.get("CreateDate")
            if created and created < threshold:
                findings.append(Finding(
                    rule_id="CIS-1.4",
                    title=f"Access key not rotated: {username}/{key_meta['AccessKeyId']}",
                    description=f"Access key {key_meta['AccessKeyId']} created on "
                                f"{created.isoformat()} exceeds 90-day rotation policy.",
                    severity=Severity.MEDIUM.value,
                    service="IAM",
                    resource_type="AWS::IAM::AccessKey",
                    resource_id=key_meta["AccessKeyId"],
                    cis_section="1.4",
                    compliance_frameworks=["CIS", "SOC2"],
                ))
    return findings


@cis_rule("CIS-1.5", "Ensure IAM password policy requires uppercase")
def check_password_policy_upper(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 1.5 -- Password policy must require at least one uppercase letter."""
    findings: list[Finding] = []
    iam = session.client("iam", region_name=region)
    policy = _safe_call(iam.get_account_password_policy, default=None)
    if policy is None:
        findings.append(Finding(
            rule_id="CIS-1.5",
            title="No IAM password policy configured",
            description="The account does not have an IAM password policy set.",
            severity=Severity.HIGH.value,
            service="IAM",
            resource_type="AWS::IAM::AccountPasswordPolicy",
            resource_id="password-policy",
            cis_section="1.5",
            compliance_frameworks=["CIS", "SOC2", "HIPAA"],
        ))
        return findings
    pp = policy.get("PasswordPolicy", {})
    if not pp.get("RequireUppercaseCharacters", False):
        findings.append(Finding(
            rule_id="CIS-1.5",
            title="Password policy does not require uppercase letters",
            description="IAM password policy should require at least one uppercase letter.",
            severity=Severity.MEDIUM.value,
            service="IAM",
            resource_type="AWS::IAM::AccountPasswordPolicy",
            resource_id="password-policy",
            cis_section="1.5",
            compliance_frameworks=["CIS"],
        ))
    return findings


@cis_rule("CIS-1.6", "Ensure IAM password policy requires lowercase")
def check_password_policy_lower(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 1.6 -- Password policy must require lowercase."""
    findings: list[Finding] = []
    iam = session.client("iam", region_name=region)
    policy = _safe_call(iam.get_account_password_policy, default=None)
    if policy is None:
        return findings  # already flagged by 1.5
    pp = policy.get("PasswordPolicy", {})
    if not pp.get("RequireLowercaseCharacters", False):
        findings.append(Finding(
            rule_id="CIS-1.6",
            title="Password policy does not require lowercase letters",
            description="IAM password policy should require at least one lowercase letter.",
            severity=Severity.MEDIUM.value,
            service="IAM",
            resource_type="AWS::IAM::AccountPasswordPolicy",
            resource_id="password-policy",
            cis_section="1.6",
            compliance_frameworks=["CIS"],
        ))
    return findings


@cis_rule("CIS-1.7", "Ensure IAM password policy requires symbols")
def check_password_policy_symbols(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 1.7 -- Password policy must require symbols."""
    findings: list[Finding] = []
    iam = session.client("iam", region_name=region)
    policy = _safe_call(iam.get_account_password_policy, default=None)
    if policy is None:
        return findings
    pp = policy.get("PasswordPolicy", {})
    if not pp.get("RequireSymbols", False):
        findings.append(Finding(
            rule_id="CIS-1.7",
            title="Password policy does not require symbols",
            description="IAM password policy should require at least one symbol.",
            severity=Severity.MEDIUM.value,
            service="IAM",
            resource_type="AWS::IAM::AccountPasswordPolicy",
            resource_id="password-policy",
            cis_section="1.7",
            compliance_frameworks=["CIS"],
        ))
    return findings


@cis_rule("CIS-1.8", "Ensure IAM password policy requires numbers")
def check_password_policy_numbers(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 1.8 -- Password policy must require numbers."""
    findings: list[Finding] = []
    iam = session.client("iam", region_name=region)
    policy = _safe_call(iam.get_account_password_policy, default=None)
    if policy is None:
        return findings
    pp = policy.get("PasswordPolicy", {})
    if not pp.get("RequireNumbers", False):
        findings.append(Finding(
            rule_id="CIS-1.8",
            title="Password policy does not require numbers",
            description="IAM password policy should require at least one number.",
            severity=Severity.MEDIUM.value,
            service="IAM",
            resource_type="AWS::IAM::AccountPasswordPolicy",
            resource_id="password-policy",
            cis_section="1.8",
            compliance_frameworks=["CIS"],
        ))
    return findings


@cis_rule("CIS-1.9", "Ensure IAM password policy minimum length >= 14")
def check_password_min_length(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 1.9 -- Minimum password length should be at least 14 characters."""
    findings: list[Finding] = []
    iam = session.client("iam", region_name=region)
    policy = _safe_call(iam.get_account_password_policy, default=None)
    if policy is None:
        return findings
    pp = policy.get("PasswordPolicy", {})
    min_len = pp.get("MinimumPasswordLength", 0)
    if min_len < 14:
        findings.append(Finding(
            rule_id="CIS-1.9",
            title=f"Password minimum length is {min_len} (should be >= 14)",
            description=f"IAM password policy minimum length is {min_len}, below the "
                        "CIS recommendation of 14 characters.",
            severity=Severity.MEDIUM.value,
            service="IAM",
            resource_type="AWS::IAM::AccountPasswordPolicy",
            resource_id="password-policy",
            cis_section="1.9",
            compliance_frameworks=["CIS"],
        ))
    return findings


@cis_rule("CIS-1.10", "Ensure IAM password policy prevents reuse")
def check_password_reuse(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 1.10 -- Password reuse prevention should be set to 24 or more."""
    findings: list[Finding] = []
    iam = session.client("iam", region_name=region)
    policy = _safe_call(iam.get_account_password_policy, default=None)
    if policy is None:
        return findings
    pp = policy.get("PasswordPolicy", {})
    reuse = pp.get("PasswordReusePrevention", 0)
    if reuse < 24:
        findings.append(Finding(
            rule_id="CIS-1.10",
            title=f"Password reuse prevention set to {reuse} (should be >= 24)",
            description="IAM password policy should prevent reuse of last 24 passwords.",
            severity=Severity.LOW.value,
            service="IAM",
            resource_type="AWS::IAM::AccountPasswordPolicy",
            resource_id="password-policy",
            cis_section="1.10",
            compliance_frameworks=["CIS"],
        ))
    return findings


@cis_rule("CIS-1.11", "Ensure no root account access key exists")
def check_no_root_keys(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 1.11 -- Root account should have no access keys."""
    # Shares logic with 1.1 but focuses specifically on access key existence
    findings: list[Finding] = []
    iam = session.client("iam", region_name=region)
    summary = _safe_call(iam.get_account_summary, default={})
    if not summary:
        return findings
    data = summary.get("SummaryMap", {})
    if data.get("AccountAccessKeysPresent", 0) > 0:
        findings.append(Finding(
            rule_id="CIS-1.11",
            title="Root account access keys exist",
            description="The root account has active access keys which should be removed.",
            severity=Severity.CRITICAL.value,
            service="IAM",
            resource_type="AWS::IAM::Root",
            resource_id="root",
            cis_section="1.11",
            compliance_frameworks=["CIS", "SOC2", "HIPAA"],
        ))
    return findings


@cis_rule("CIS-1.12", "Ensure MFA is enabled for root account")
def check_root_mfa(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 1.12 -- Root account must have MFA enabled."""
    findings: list[Finding] = []
    iam = session.client("iam", region_name=region)
    summary = _safe_call(iam.get_account_summary, default={})
    if not summary:
        return findings
    data = summary.get("SummaryMap", {})
    if data.get("AccountMFAEnabled", 0) != 1:
        findings.append(Finding(
            rule_id="CIS-1.12",
            title="Root account MFA is not enabled",
            description="MFA should be enabled for the root account for enhanced security.",
            severity=Severity.CRITICAL.value,
            service="IAM",
            resource_type="AWS::IAM::Root",
            resource_id="root",
            cis_section="1.12",
            compliance_frameworks=["CIS", "SOC2", "HIPAA"],
        ))
    return findings


@cis_rule("CIS-1.13", "Ensure IAM policies are not attached to users directly")
def check_no_user_policies(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 1.13 -- Policies should be attached to groups/roles, not users."""
    findings: list[Finding] = []
    iam = session.client("iam", region_name=region)
    users = _safe_call(iam.list_users, default={})
    for user in (users or {}).get("Users", []):
        username = user["UserName"]
        attached = _safe_call(
            iam.list_attached_user_policies, UserName=username, default={}
        )
        inline = _safe_call(
            iam.list_user_policies, UserName=username, default={}
        )
        attached_count = len((attached or {}).get("AttachedPolicies", []))
        inline_count = len((inline or {}).get("PolicyNames", []))
        if attached_count > 0 or inline_count > 0:
            findings.append(Finding(
                rule_id="CIS-1.13",
                title=f"IAM user '{username}' has directly attached policies",
                description=f"User '{username}' has {attached_count} attached and "
                            f"{inline_count} inline policies. Policies should be attached "
                            "to groups or roles instead.",
                severity=Severity.MEDIUM.value,
                service="IAM",
                resource_type="AWS::IAM::User",
                resource_id=username,
                resource_arn=user.get("Arn"),
                cis_section="1.13",
                compliance_frameworks=["CIS", "SOC2"],
                remediation=RemediationAction(
                    action_id="move_policies_to_group",
                    description=f"Move policies from user {username} to groups",
                    service="IAM",
                    api_call="iam:DetachUserPolicy",
                    difficulty=RemediationDifficulty.MODERATE,
                ),
            ))
    return findings


@cis_rule("CIS-1.14", "Ensure hardware MFA for root account")
def check_root_hardware_mfa(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 1.14 -- Root account should use hardware MFA."""
    findings: list[Finding] = []
    iam = session.client("iam", region_name=region)
    # Check virtual MFA devices for root
    virt_mfa = _safe_call(iam.list_virtual_mfa_devices, default={})
    for device in (virt_mfa or {}).get("VirtualMFADevices", []):
        user = device.get("User", {})
        arn = user.get("Arn", "")
        if arn.endswith(":root"):
            findings.append(Finding(
                rule_id="CIS-1.14",
                title="Root account uses virtual MFA instead of hardware MFA",
                description="Root account should use a hardware MFA device for stronger security.",
                severity=Severity.MEDIUM.value,
                service="IAM",
                resource_type="AWS::IAM::Root",
                resource_id="root",
                cis_section="1.14",
                compliance_frameworks=["CIS"],
            ))
            break
    return findings


# ============================================================================
# S3 Rules (CIS 2.x)
# ============================================================================

@cis_rule("CIS-2.1.1", "Ensure S3 buckets deny HTTP requests")
def check_s3_deny_http(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 2.1.1 -- S3 bucket policies should deny non-HTTPS requests."""
    findings: list[Finding] = []
    s3 = session.client("s3", region_name=region)
    buckets = _safe_call(s3.list_buckets, default={})
    import json as _json

    for bucket in (buckets or {}).get("Buckets", []):
        name = bucket["Name"]
        policy_str = _safe_call(s3.get_bucket_policy, Bucket=name, default=None)
        denies_http = False
        if policy_str:
            try:
                policy = _json.loads(policy_str.get("Policy", "{}"))
                for stmt in policy.get("Statement", []):
                    cond = stmt.get("Condition", {})
                    if (stmt.get("Effect") == "Deny" and
                            cond.get("Bool", {}).get("aws:SecureTransport") == "false"):
                        denies_http = True
                        break
            except (ValueError, KeyError):
                pass

        if not denies_http:
            findings.append(Finding(
                rule_id="CIS-2.1.1",
                title=f"S3 bucket '{name}' allows HTTP requests",
                description=f"Bucket '{name}' does not have a policy to deny non-HTTPS requests.",
                severity=Severity.HIGH.value,
                service="S3",
                resource_type="AWS::S3::Bucket",
                resource_id=name,
                cis_section="2.1.1",
                compliance_frameworks=["CIS", "SOC2", "HIPAA"],
                remediation=RemediationAction(
                    action_id="s3_deny_http",
                    description=f"Add deny-HTTP policy to bucket {name}",
                    service="S3",
                    api_call="s3:PutBucketPolicy",
                    parameters={"Bucket": name},
                    difficulty=RemediationDifficulty.EASY,
                ),
            ))
    return findings


@cis_rule("CIS-2.1.2", "Ensure S3 bucket versioning is enabled")
def check_s3_versioning(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 2.1.2 -- S3 buckets should have versioning enabled."""
    findings: list[Finding] = []
    s3 = session.client("s3", region_name=region)
    buckets = _safe_call(s3.list_buckets, default={})

    for bucket in (buckets or {}).get("Buckets", []):
        name = bucket["Name"]
        versioning = _safe_call(s3.get_bucket_versioning, Bucket=name, default={})
        status = (versioning or {}).get("Status", "")
        if status != "Enabled":
            findings.append(Finding(
                rule_id="CIS-2.1.2",
                title=f"S3 bucket '{name}' versioning is not enabled",
                description=f"Bucket '{name}' does not have versioning enabled ({status or 'Disabled'}).",
                severity=Severity.MEDIUM.value,
                service="S3",
                resource_type="AWS::S3::Bucket",
                resource_id=name,
                cis_section="2.1.2",
                compliance_frameworks=["CIS", "SOC2"],
                remediation=RemediationAction(
                    action_id="enable_s3_versioning",
                    description=f"Enable versioning for bucket {name}",
                    service="S3",
                    api_call="s3:PutBucketVersioning",
                    parameters={"Bucket": name},
                    difficulty=RemediationDifficulty.EASY,
                ),
            ))
    return findings


@cis_rule("CIS-2.1.3", "Ensure S3 default encryption is enabled")
def check_s3_encryption(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 2.1.3 -- S3 buckets should have default encryption."""
    findings: list[Finding] = []
    s3 = session.client("s3", region_name=region)
    buckets = _safe_call(s3.list_buckets, default={})

    for bucket in (buckets or {}).get("Buckets", []):
        name = bucket["Name"]
        enc = _safe_call(s3.get_bucket_encryption, Bucket=name, default=None)
        if enc is None:
            findings.append(Finding(
                rule_id="CIS-2.1.3",
                title=f"S3 bucket '{name}' default encryption not enabled",
                description=f"Bucket '{name}' does not have server-side encryption configured.",
                severity=Severity.HIGH.value,
                service="S3",
                resource_type="AWS::S3::Bucket",
                resource_id=name,
                cis_section="2.1.3",
                compliance_frameworks=["CIS", "SOC2", "HIPAA"],
                remediation=RemediationAction(
                    action_id="enable_s3_encryption",
                    description=f"Enable AES-256 default encryption for bucket {name}",
                    service="S3",
                    api_call="s3:PutBucketEncryption",
                    parameters={"Bucket": name},
                    difficulty=RemediationDifficulty.EASY,
                ),
            ))
    return findings


@cis_rule("CIS-2.1.4", "Ensure S3 public access is blocked")
def check_s3_public_access(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 2.1.4 -- S3 buckets should have public access blocked."""
    findings: list[Finding] = []
    s3 = session.client("s3", region_name=region)
    buckets = _safe_call(s3.list_buckets, default={})

    for bucket in (buckets or {}).get("Buckets", []):
        name = bucket["Name"]
        pub = _safe_call(
            s3.get_public_access_block, Bucket=name, default=None
        )
        if pub is None:
            findings.append(Finding(
                rule_id="CIS-2.1.4",
                title=f"S3 bucket '{name}' has no public access block",
                description=f"Bucket '{name}' does not have public access block configuration.",
                severity=Severity.CRITICAL.value,
                service="S3",
                resource_type="AWS::S3::Bucket",
                resource_id=name,
                cis_section="2.1.4",
                compliance_frameworks=["CIS", "SOC2", "HIPAA"],
                remediation=RemediationAction(
                    action_id="block_s3_public_access",
                    description=f"Block all public access for bucket {name}",
                    service="S3",
                    api_call="s3:PutPublicAccessBlock",
                    parameters={"Bucket": name},
                    difficulty=RemediationDifficulty.EASY,
                ),
            ))
        else:
            config = pub.get("PublicAccessBlockConfiguration", {})
            if not all([
                config.get("BlockPublicAcls", False),
                config.get("IgnorePublicAcls", False),
                config.get("BlockPublicPolicy", False),
                config.get("RestrictPublicBuckets", False),
            ]):
                findings.append(Finding(
                    rule_id="CIS-2.1.4",
                    title=f"S3 bucket '{name}' public access block is incomplete",
                    description=f"Bucket '{name}' does not fully block public access.",
                    severity=Severity.HIGH.value,
                    service="S3",
                    resource_type="AWS::S3::Bucket",
                    resource_id=name,
                    cis_section="2.1.4",
                    compliance_frameworks=["CIS", "SOC2", "HIPAA"],
                    remediation=RemediationAction(
                        action_id="block_s3_public_access",
                        description=f"Enable all public access block settings for bucket {name}",
                        service="S3",
                        api_call="s3:PutPublicAccessBlock",
                        parameters={"Bucket": name},
                        difficulty=RemediationDifficulty.EASY,
                    ),
                ))
    return findings


@cis_rule("CIS-2.1.5", "Ensure S3 bucket logging is enabled")
def check_s3_logging(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 2.1.5 -- S3 buckets should have access logging enabled."""
    findings: list[Finding] = []
    s3 = session.client("s3", region_name=region)
    buckets = _safe_call(s3.list_buckets, default={})

    for bucket in (buckets or {}).get("Buckets", []):
        name = bucket["Name"]
        logging_conf = _safe_call(s3.get_bucket_logging, Bucket=name, default={})
        if not (logging_conf or {}).get("LoggingEnabled"):
            findings.append(Finding(
                rule_id="CIS-2.1.5",
                title=f"S3 bucket '{name}' access logging not enabled",
                description=f"Bucket '{name}' does not have server access logging enabled.",
                severity=Severity.MEDIUM.value,
                service="S3",
                resource_type="AWS::S3::Bucket",
                resource_id=name,
                cis_section="2.1.5",
                compliance_frameworks=["CIS", "SOC2"],
            ))
    return findings


# ============================================================================
# CloudTrail Rules (CIS 3.x)
# ============================================================================

@cis_rule("CIS-3.1", "Ensure CloudTrail is enabled in all regions")
def check_cloudtrail_all_regions(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 3.1 -- CloudTrail must be enabled with multi-region trail."""
    findings: list[Finding] = []
    ct = session.client("cloudtrail", region_name=region)
    trails = _safe_call(ct.describe_trails, default={})

    multi_region = False
    for trail in (trails or {}).get("trailList", []):
        if trail.get("IsMultiRegionTrail", False):
            status = _safe_call(ct.get_trail_status, Name=trail["TrailARN"], default={})
            if (status or {}).get("IsLogging", False):
                multi_region = True
                break

    if not multi_region:
        findings.append(Finding(
            rule_id="CIS-3.1",
            title="No multi-region CloudTrail trail is active",
            description="CloudTrail should have at least one multi-region trail that is actively logging.",
            severity=Severity.CRITICAL.value,
            service="CloudTrail",
            resource_type="AWS::CloudTrail::Trail",
            resource_id="multi-region-trail",
            cis_section="3.1",
            compliance_frameworks=["CIS", "SOC2", "HIPAA"],
            remediation=RemediationAction(
                action_id="enable_cloudtrail",
                description="Create multi-region CloudTrail trail",
                service="CloudTrail",
                api_call="cloudtrail:CreateTrail",
                difficulty=RemediationDifficulty.MODERATE,
            ),
        ))
    return findings


@cis_rule("CIS-3.2", "Ensure CloudTrail log file validation is enabled")
def check_cloudtrail_validation(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 3.2 -- CloudTrail log file integrity validation should be on."""
    findings: list[Finding] = []
    ct = session.client("cloudtrail", region_name=region)
    trails = _safe_call(ct.describe_trails, default={})

    for trail in (trails or {}).get("trailList", []):
        if not trail.get("LogFileValidationEnabled", False):
            findings.append(Finding(
                rule_id="CIS-3.2",
                title=f"CloudTrail '{trail['Name']}' log validation disabled",
                description=f"Trail '{trail['Name']}' does not have log file validation enabled.",
                severity=Severity.MEDIUM.value,
                service="CloudTrail",
                resource_type="AWS::CloudTrail::Trail",
                resource_id=trail["Name"],
                resource_arn=trail.get("TrailARN"),
                cis_section="3.2",
                compliance_frameworks=["CIS", "SOC2"],
            ))
    return findings


@cis_rule("CIS-3.3", "Ensure CloudTrail S3 bucket is not publicly accessible")
def check_cloudtrail_bucket_public(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 3.3 -- S3 bucket storing CloudTrail logs must not be public."""
    findings: list[Finding] = []
    ct = session.client("cloudtrail", region_name=region)
    s3 = session.client("s3", region_name=region)
    trails = _safe_call(ct.describe_trails, default={})

    for trail in (trails or {}).get("trailList", []):
        bucket = trail.get("S3BucketName")
        if not bucket:
            continue
        acl = _safe_call(s3.get_bucket_acl, Bucket=bucket, default=None)
        if acl:
            for grant in acl.get("Grants", []):
                grantee = grant.get("Grantee", {})
                uri = grantee.get("URI", "")
                if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                    findings.append(Finding(
                        rule_id="CIS-3.3",
                        title=f"CloudTrail bucket '{bucket}' is publicly accessible",
                        description=f"S3 bucket '{bucket}' for trail '{trail['Name']}' "
                                    "has public access via ACL grants.",
                        severity=Severity.CRITICAL.value,
                        service="CloudTrail",
                        resource_type="AWS::S3::Bucket",
                        resource_id=bucket,
                        cis_section="3.3",
                        compliance_frameworks=["CIS", "SOC2", "HIPAA"],
                    ))
                    break
    return findings


@cis_rule("CIS-3.4", "Ensure CloudTrail logs are encrypted with KMS")
def check_cloudtrail_encryption(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 3.4 -- CloudTrail logs should be encrypted with a KMS CMK."""
    findings: list[Finding] = []
    ct = session.client("cloudtrail", region_name=region)
    trails = _safe_call(ct.describe_trails, default={})

    for trail in (trails or {}).get("trailList", []):
        if not trail.get("KmsKeyId"):
            findings.append(Finding(
                rule_id="CIS-3.4",
                title=f"CloudTrail '{trail['Name']}' not encrypted with KMS",
                description=f"Trail '{trail['Name']}' does not use KMS CMK encryption.",
                severity=Severity.HIGH.value,
                service="CloudTrail",
                resource_type="AWS::CloudTrail::Trail",
                resource_id=trail["Name"],
                resource_arn=trail.get("TrailARN"),
                cis_section="3.4",
                compliance_frameworks=["CIS", "HIPAA"],
            ))
    return findings


# ============================================================================
# VPC / EC2 / Networking Rules (CIS 4.x / 5.x)
# ============================================================================

@cis_rule("CIS-4.1", "Ensure no security group allows unrestricted ingress to port 22")
def check_sg_ssh_open(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 4.1 -- No security group should allow 0.0.0.0/0 SSH."""
    findings: list[Finding] = []
    ec2 = session.client("ec2", region_name=region)
    sgs = _safe_call(ec2.describe_security_groups, default={})

    for sg in (sgs or {}).get("SecurityGroups", []):
        for perm in sg.get("IpPermissions", []):
            from_port = perm.get("FromPort", 0)
            to_port = perm.get("ToPort", 0)
            if from_port <= 22 <= to_port or (from_port == 0 and to_port == 0):
                for ip_range in perm.get("IpRanges", []):
                    if ip_range.get("CidrIp") == "0.0.0.0/0":
                        findings.append(Finding(
                            rule_id="CIS-4.1",
                            title=f"Security group {sg['GroupId']} allows SSH from 0.0.0.0/0",
                            description=f"Security group '{sg.get('GroupName', sg['GroupId'])}' "
                                        "allows unrestricted SSH access from the internet.",
                            severity=Severity.CRITICAL.value,
                            service="EC2",
                            resource_type="AWS::EC2::SecurityGroup",
                            resource_id=sg["GroupId"],
                            cis_section="4.1",
                            compliance_frameworks=["CIS", "SOC2", "HIPAA"],
                            remediation=RemediationAction(
                                action_id="restrict_sg_ssh",
                                description=f"Remove SSH 0.0.0.0/0 from {sg['GroupId']}",
                                service="EC2",
                                api_call="ec2:RevokeSecurityGroupIngress",
                                parameters={
                                    "GroupId": sg["GroupId"],
                                    "FromPort": 22,
                                    "ToPort": 22,
                                    "CidrIp": "0.0.0.0/0",
                                },
                                difficulty=RemediationDifficulty.EASY,
                            ),
                        ))
                for ipv6_range in perm.get("Ipv6Ranges", []):
                    if ipv6_range.get("CidrIpv6") == "::/0":
                        findings.append(Finding(
                            rule_id="CIS-4.1",
                            title=f"Security group {sg['GroupId']} allows SSH from ::/0",
                            description=f"Security group '{sg.get('GroupName', sg['GroupId'])}' "
                                        "allows unrestricted IPv6 SSH access.",
                            severity=Severity.CRITICAL.value,
                            service="EC2",
                            resource_type="AWS::EC2::SecurityGroup",
                            resource_id=sg["GroupId"],
                            cis_section="4.1",
                            compliance_frameworks=["CIS", "SOC2", "HIPAA"],
                        ))
    return findings


@cis_rule("CIS-4.2", "Ensure no security group allows unrestricted ingress to port 3389")
def check_sg_rdp_open(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 4.2 -- No security group should allow 0.0.0.0/0 RDP."""
    findings: list[Finding] = []
    ec2 = session.client("ec2", region_name=region)
    sgs = _safe_call(ec2.describe_security_groups, default={})

    for sg in (sgs or {}).get("SecurityGroups", []):
        for perm in sg.get("IpPermissions", []):
            from_port = perm.get("FromPort", 0)
            to_port = perm.get("ToPort", 0)
            if from_port <= 3389 <= to_port or (from_port == 0 and to_port == 0):
                for ip_range in perm.get("IpRanges", []):
                    if ip_range.get("CidrIp") == "0.0.0.0/0":
                        findings.append(Finding(
                            rule_id="CIS-4.2",
                            title=f"Security group {sg['GroupId']} allows RDP from 0.0.0.0/0",
                            description=f"Security group '{sg.get('GroupName', sg['GroupId'])}' "
                                        "allows unrestricted RDP access from the internet.",
                            severity=Severity.CRITICAL.value,
                            service="EC2",
                            resource_type="AWS::EC2::SecurityGroup",
                            resource_id=sg["GroupId"],
                            cis_section="4.2",
                            compliance_frameworks=["CIS", "SOC2", "HIPAA"],
                            remediation=RemediationAction(
                                action_id="restrict_sg_rdp",
                                description=f"Remove RDP 0.0.0.0/0 from {sg['GroupId']}",
                                service="EC2",
                                api_call="ec2:RevokeSecurityGroupIngress",
                                parameters={
                                    "GroupId": sg["GroupId"],
                                    "FromPort": 3389,
                                    "ToPort": 3389,
                                    "CidrIp": "0.0.0.0/0",
                                },
                                difficulty=RemediationDifficulty.EASY,
                            ),
                        ))
    return findings


@cis_rule("CIS-4.3", "Ensure default security group restricts all traffic")
def check_default_sg(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 4.3 -- Default security group should have no inbound/outbound rules."""
    findings: list[Finding] = []
    ec2 = session.client("ec2", region_name=region)
    sgs = _safe_call(
        ec2.describe_security_groups,
        Filters=[{"Name": "group-name", "Values": ["default"]}],
        default={},
    )

    for sg in (sgs or {}).get("SecurityGroups", []):
        if sg.get("IpPermissions") or sg.get("IpPermissionsEgress"):
            # Filter out the default egress rule
            non_default_egress = [
                p for p in sg.get("IpPermissionsEgress", [])
                if not (
                    p.get("IpProtocol") == "-1" and
                    any(r.get("CidrIp") == "0.0.0.0/0" for r in p.get("IpRanges", []))
                )
            ]
            if sg.get("IpPermissions") or non_default_egress:
                findings.append(Finding(
                    rule_id="CIS-4.3",
                    title=f"Default security group {sg['GroupId']} has active rules",
                    description="The default security group should restrict all traffic. "
                                "Custom rules found.",
                    severity=Severity.HIGH.value,
                    service="EC2",
                    resource_type="AWS::EC2::SecurityGroup",
                    resource_id=sg["GroupId"],
                    cis_section="4.3",
                    compliance_frameworks=["CIS", "SOC2"],
                ))
    return findings


@cis_rule("CIS-4.4", "Ensure VPC flow logging is enabled")
def check_vpc_flow_logs(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 4.4 -- VPC flow logging should be enabled for all VPCs."""
    findings: list[Finding] = []
    ec2 = session.client("ec2", region_name=region)
    vpcs = _safe_call(ec2.describe_vpcs, default={})
    flow_logs = _safe_call(ec2.describe_flow_logs, default={})

    logged_vpcs = {
        fl["ResourceId"]
        for fl in (flow_logs or {}).get("FlowLogs", [])
        if fl.get("FlowLogStatus") == "ACTIVE"
    }

    for vpc in (vpcs or {}).get("Vpcs", []):
        vpc_id = vpc["VpcId"]
        if vpc_id not in logged_vpcs:
            findings.append(Finding(
                rule_id="CIS-4.4",
                title=f"VPC {vpc_id} does not have flow logging enabled",
                description=f"VPC '{vpc_id}' does not have flow logs capturing network traffic.",
                severity=Severity.HIGH.value,
                service="VPC",
                resource_type="AWS::EC2::VPC",
                resource_id=vpc_id,
                cis_section="4.4",
                compliance_frameworks=["CIS", "SOC2", "HIPAA"],
                remediation=RemediationAction(
                    action_id="enable_vpc_flow_logs",
                    description=f"Enable flow logs for VPC {vpc_id}",
                    service="EC2",
                    api_call="ec2:CreateFlowLogs",
                    parameters={"ResourceIds": [vpc_id]},
                    difficulty=RemediationDifficulty.MODERATE,
                ),
            ))
    return findings


@cis_rule("CIS-4.5", "Ensure no security group allows unrestricted ingress to all ports")
def check_sg_all_ports_open(session: boto3.Session, region: str) -> list[Finding]:
    """CIS 4.5 -- No security group should allow 0.0.0.0/0 on all ports."""
    findings: list[Finding] = []
    ec2 = session.client("ec2", region_name=region)
    sgs = _safe_call(ec2.describe_security_groups, default={})

    for sg in (sgs or {}).get("SecurityGroups", []):
        for perm in sg.get("IpPermissions", []):
            if perm.get("IpProtocol") == "-1":
                for ip_range in perm.get("IpRanges", []):
                    if ip_range.get("CidrIp") == "0.0.0.0/0":
                        findings.append(Finding(
                            rule_id="CIS-4.5",
                            title=f"SG {sg['GroupId']} allows all traffic from 0.0.0.0/0",
                            description=f"Security group '{sg.get('GroupName', sg['GroupId'])}' "
                                        "has an inbound rule allowing all protocols/ports from "
                                        "0.0.0.0/0.",
                            severity=Severity.CRITICAL.value,
                            service="EC2",
                            resource_type="AWS::EC2::SecurityGroup",
                            resource_id=sg["GroupId"],
                            cis_section="4.5",
                            compliance_frameworks=["CIS", "SOC2", "HIPAA"],
                        ))
    return findings


# ============================================================================
# RDS Rules
# ============================================================================

@cis_rule("CIS-RDS-1", "Ensure RDS instances are not publicly accessible")
def check_rds_public(session: boto3.Session, region: str) -> list[Finding]:
    """RDS instances should not be publicly accessible."""
    findings: list[Finding] = []
    rds = session.client("rds", region_name=region)
    dbs = _safe_call(rds.describe_db_instances, default={})

    for db in (dbs or {}).get("DBInstances", []):
        if db.get("PubliclyAccessible", False):
            findings.append(Finding(
                rule_id="CIS-RDS-1",
                title=f"RDS instance '{db['DBInstanceIdentifier']}' is publicly accessible",
                description=f"RDS instance '{db['DBInstanceIdentifier']}' has PubliclyAccessible "
                            "set to true, exposing it to the internet.",
                severity=Severity.CRITICAL.value,
                service="RDS",
                resource_type="AWS::RDS::DBInstance",
                resource_id=db["DBInstanceIdentifier"],
                resource_arn=db.get("DBInstanceArn"),
                compliance_frameworks=["CIS", "SOC2", "HIPAA"],
                remediation=RemediationAction(
                    action_id="disable_rds_public_access",
                    description=f"Disable public access for RDS {db['DBInstanceIdentifier']}",
                    service="RDS",
                    api_call="rds:ModifyDBInstance",
                    parameters={
                        "DBInstanceIdentifier": db["DBInstanceIdentifier"],
                        "PubliclyAccessible": False,
                    },
                    difficulty=RemediationDifficulty.MODERATE,
                ),
            ))
    return findings


@cis_rule("CIS-RDS-2", "Ensure RDS encryption at rest is enabled")
def check_rds_encryption(session: boto3.Session, region: str) -> list[Finding]:
    """RDS instances should have encryption at rest enabled."""
    findings: list[Finding] = []
    rds = session.client("rds", region_name=region)
    dbs = _safe_call(rds.describe_db_instances, default={})

    for db in (dbs or {}).get("DBInstances", []):
        if not db.get("StorageEncrypted", False):
            findings.append(Finding(
                rule_id="CIS-RDS-2",
                title=f"RDS instance '{db['DBInstanceIdentifier']}' not encrypted at rest",
                description=f"RDS instance '{db['DBInstanceIdentifier']}' does not have "
                            "storage encryption enabled.",
                severity=Severity.HIGH.value,
                service="RDS",
                resource_type="AWS::RDS::DBInstance",
                resource_id=db["DBInstanceIdentifier"],
                resource_arn=db.get("DBInstanceArn"),
                compliance_frameworks=["CIS", "SOC2", "HIPAA"],
            ))
    return findings


@cis_rule("CIS-RDS-3", "Ensure RDS automated backups are enabled")
def check_rds_backups(session: boto3.Session, region: str) -> list[Finding]:
    """RDS instances should have automated backups with sufficient retention."""
    findings: list[Finding] = []
    rds = session.client("rds", region_name=region)
    dbs = _safe_call(rds.describe_db_instances, default={})

    for db in (dbs or {}).get("DBInstances", []):
        retention = db.get("BackupRetentionPeriod", 0)
        if retention < 7:
            findings.append(Finding(
                rule_id="CIS-RDS-3",
                title=f"RDS '{db['DBInstanceIdentifier']}' backup retention is {retention} days",
                description=f"RDS instance backup retention is {retention} days, should be at least 7.",
                severity=Severity.MEDIUM.value,
                service="RDS",
                resource_type="AWS::RDS::DBInstance",
                resource_id=db["DBInstanceIdentifier"],
                compliance_frameworks=["CIS", "SOC2"],
            ))
    return findings


@cis_rule("CIS-RDS-4", "Ensure RDS Multi-AZ is enabled for production")
def check_rds_multi_az(session: boto3.Session, region: str) -> list[Finding]:
    """RDS instances should use Multi-AZ for high availability."""
    findings: list[Finding] = []
    rds = session.client("rds", region_name=region)
    dbs = _safe_call(rds.describe_db_instances, default={})

    for db in (dbs or {}).get("DBInstances", []):
        if not db.get("MultiAZ", False):
            findings.append(Finding(
                rule_id="CIS-RDS-4",
                title=f"RDS '{db['DBInstanceIdentifier']}' is not Multi-AZ",
                description=f"RDS instance '{db['DBInstanceIdentifier']}' is running in a "
                            "single availability zone.",
                severity=Severity.MEDIUM.value,
                service="RDS",
                resource_type="AWS::RDS::DBInstance",
                resource_id=db["DBInstanceIdentifier"],
                compliance_frameworks=["CIS", "SOC2"],
            ))
    return findings


# ============================================================================
# EC2 Instance Rules
# ============================================================================

@cis_rule("CIS-EC2-1", "Ensure EBS volumes are encrypted")
def check_ebs_encryption(session: boto3.Session, region: str) -> list[Finding]:
    """EBS volumes should be encrypted."""
    findings: list[Finding] = []
    ec2 = session.client("ec2", region_name=region)
    volumes = _safe_call(ec2.describe_volumes, default={})

    for vol in (volumes or {}).get("Volumes", []):
        if not vol.get("Encrypted", False):
            findings.append(Finding(
                rule_id="CIS-EC2-1",
                title=f"EBS volume {vol['VolumeId']} is not encrypted",
                description=f"EBS volume {vol['VolumeId']} does not have encryption enabled.",
                severity=Severity.HIGH.value,
                service="EC2",
                resource_type="AWS::EC2::Volume",
                resource_id=vol["VolumeId"],
                compliance_frameworks=["CIS", "HIPAA"],
                remediation=RemediationAction(
                    action_id="encrypt_ebs_volume",
                    description=f"Enable encryption on EBS volume {vol['VolumeId']}",
                    service="EC2",
                    api_call="ec2:CreateSnapshot",
                    difficulty=RemediationDifficulty.HARD,
                    reversible=False,
                ),
            ))
    return findings


@cis_rule("CIS-EC2-2", "Ensure EC2 instances use IMDSv2")
def check_imdsv2(session: boto3.Session, region: str) -> list[Finding]:
    """EC2 instances should require IMDSv2 (instance metadata service v2)."""
    findings: list[Finding] = []
    ec2 = session.client("ec2", region_name=region)
    reservations = _safe_call(ec2.describe_instances, default={})

    for res in (reservations or {}).get("Reservations", []):
        for inst in res.get("Instances", []):
            md_options = inst.get("MetadataOptions", {})
            if md_options.get("HttpTokens") != "required":
                findings.append(Finding(
                    rule_id="CIS-EC2-2",
                    title=f"EC2 instance {inst['InstanceId']} not using IMDSv2",
                    description=f"Instance {inst['InstanceId']} does not require IMDSv2 tokens.",
                    severity=Severity.HIGH.value,
                    service="EC2",
                    resource_type="AWS::EC2::Instance",
                    resource_id=inst["InstanceId"],
                    compliance_frameworks=["CIS", "SOC2"],
                    remediation=RemediationAction(
                        action_id="enforce_imdsv2",
                        description=f"Enforce IMDSv2 on instance {inst['InstanceId']}",
                        service="EC2",
                        api_call="ec2:ModifyInstanceMetadataOptions",
                        parameters={
                            "InstanceId": inst["InstanceId"],
                            "HttpTokens": "required",
                        },
                        difficulty=RemediationDifficulty.EASY,
                    ),
                ))
    return findings


@cis_rule("CIS-EC2-3", "Ensure EC2 instances do not have public IPs in private subnets")
def check_ec2_public_ip(session: boto3.Session, region: str) -> list[Finding]:
    """EC2 instances in private subnets should not have public IPs."""
    findings: list[Finding] = []
    ec2 = session.client("ec2", region_name=region)
    reservations = _safe_call(ec2.describe_instances, default={})

    for res in (reservations or {}).get("Reservations", []):
        for inst in res.get("Instances", []):
            if inst.get("PublicIpAddress") and inst.get("State", {}).get("Name") == "running":
                findings.append(Finding(
                    rule_id="CIS-EC2-3",
                    title=f"EC2 instance {inst['InstanceId']} has a public IP",
                    description=f"Running instance {inst['InstanceId']} has public IP "
                                f"{inst['PublicIpAddress']}.",
                    severity=Severity.MEDIUM.value,
                    service="EC2",
                    resource_type="AWS::EC2::Instance",
                    resource_id=inst["InstanceId"],
                    compliance_frameworks=["CIS"],
                ))
    return findings


# ============================================================================
# KMS Rules
# ============================================================================

@cis_rule("CIS-KMS-1", "Ensure KMS key rotation is enabled")
def check_kms_rotation(session: boto3.Session, region: str) -> list[Finding]:
    """KMS customer managed keys should have automatic rotation enabled."""
    findings: list[Finding] = []
    kms = session.client("kms", region_name=region)
    keys = _safe_call(kms.list_keys, default={})

    for key in (keys or {}).get("Keys", []):
        key_id = key["KeyId"]
        meta = _safe_call(kms.describe_key, KeyId=key_id, default=None)
        if meta is None:
            continue
        key_meta = meta.get("KeyMetadata", {})
        if key_meta.get("KeyManager") != "CUSTOMER":
            continue
        if key_meta.get("KeyState") != "Enabled":
            continue
        rotation = _safe_call(kms.get_key_rotation_status, KeyId=key_id, default=None)
        if rotation and not rotation.get("KeyRotationEnabled", False):
            findings.append(Finding(
                rule_id="CIS-KMS-1",
                title=f"KMS key {key_id} does not have rotation enabled",
                description=f"Customer managed KMS key {key_id} does not have automatic "
                            "key rotation enabled.",
                severity=Severity.MEDIUM.value,
                service="KMS",
                resource_type="AWS::KMS::Key",
                resource_id=key_id,
                resource_arn=key_meta.get("Arn"),
                compliance_frameworks=["CIS", "HIPAA"],
                remediation=RemediationAction(
                    action_id="enable_kms_rotation",
                    description=f"Enable key rotation for {key_id}",
                    service="KMS",
                    api_call="kms:EnableKeyRotation",
                    parameters={"KeyId": key_id},
                    difficulty=RemediationDifficulty.EASY,
                ),
            ))
    return findings


# ============================================================================
# CloudWatch / Monitoring Rules
# ============================================================================

@cis_rule("CIS-MON-1", "Ensure CloudWatch log group retention is configured")
def check_cloudwatch_retention(session: boto3.Session, region: str) -> list[Finding]:
    """CloudWatch log groups should have a retention policy set."""
    findings: list[Finding] = []
    logs = session.client("logs", region_name=region)
    groups = _safe_call(logs.describe_log_groups, default={})

    for group in (groups or {}).get("logGroups", []):
        if not group.get("retentionInDays"):
            findings.append(Finding(
                rule_id="CIS-MON-1",
                title=f"Log group '{group['logGroupName']}' has no retention policy",
                description=f"CloudWatch log group '{group['logGroupName']}' has no retention "
                            "policy, logs are retained indefinitely increasing costs.",
                severity=Severity.LOW.value,
                service="CloudWatch",
                resource_type="AWS::Logs::LogGroup",
                resource_id=group["logGroupName"],
                compliance_frameworks=["CIS"],
            ))
    return findings


@cis_rule("CIS-MON-2", "Ensure a log metric filter for unauthorized API calls exists")
def check_unauthorized_api_alarm(session: boto3.Session, region: str) -> list[Finding]:
    """Log metric filter and alarm for unauthorized API calls should exist."""
    findings: list[Finding] = []
    logs = session.client("logs", region_name=region)
    cw = session.client("cloudwatch", region_name=region)

    groups = _safe_call(logs.describe_log_groups, default={})
    found_filter = False
    for group in (groups or {}).get("logGroups", []):
        filters = _safe_call(
            logs.describe_metric_filters,
            logGroupName=group["logGroupName"],
            default={},
        )
        for mf in (filters or {}).get("metricFilters", []):
            pattern = mf.get("filterPattern", "")
            if "UnauthorizedAccess" in pattern or "AccessDenied" in pattern:
                found_filter = True
                break
        if found_filter:
            break

    if not found_filter:
        findings.append(Finding(
            rule_id="CIS-MON-2",
            title="No metric filter for unauthorized API calls",
            description="A CloudWatch log metric filter and alarm should exist for "
                        "unauthorized API calls (AccessDenied, UnauthorizedAccess).",
            severity=Severity.MEDIUM.value,
            service="CloudWatch",
            resource_type="AWS::Logs::MetricFilter",
            resource_id="unauthorized-api-filter",
            compliance_frameworks=["CIS", "SOC2"],
        ))
    return findings


@cis_rule("CIS-MON-3", "Ensure a log metric filter for console sign-in without MFA exists")
def check_console_no_mfa_alarm(session: boto3.Session, region: str) -> list[Finding]:
    """Metric filter for console sign-in without MFA should exist."""
    findings: list[Finding] = []
    logs = session.client("logs", region_name=region)

    groups = _safe_call(logs.describe_log_groups, default={})
    found_filter = False
    for group in (groups or {}).get("logGroups", []):
        filters = _safe_call(
            logs.describe_metric_filters,
            logGroupName=group["logGroupName"],
            default={},
        )
        for mf in (filters or {}).get("metricFilters", []):
            pattern = mf.get("filterPattern", "")
            if "ConsoleLogin" in pattern and "MFAUsed" in pattern:
                found_filter = True
                break
        if found_filter:
            break

    if not found_filter:
        findings.append(Finding(
            rule_id="CIS-MON-3",
            title="No metric filter for console sign-in without MFA",
            description="A CloudWatch log metric filter and alarm for console logins "
                        "without MFA should be configured.",
            severity=Severity.MEDIUM.value,
            service="CloudWatch",
            resource_type="AWS::Logs::MetricFilter",
            resource_id="console-no-mfa-filter",
            compliance_frameworks=["CIS", "SOC2"],
        ))
    return findings


# ============================================================================
# Lambda Rules
# ============================================================================

@cis_rule("CIS-LAMBDA-1", "Ensure Lambda functions are not publicly accessible")
def check_lambda_public(session: boto3.Session, region: str) -> list[Finding]:
    """Lambda function policies should not allow public invocation."""
    findings: list[Finding] = []
    lam = session.client("lambda", region_name=region)
    functions = _safe_call(lam.list_functions, default={})

    import json as _json
    for fn in (functions or {}).get("Functions", []):
        fname = fn["FunctionName"]
        policy = _safe_call(lam.get_policy, FunctionName=fname, default=None)
        if policy:
            try:
                pol = _json.loads(policy.get("Policy", "{}"))
                for stmt in pol.get("Statement", []):
                    principal = stmt.get("Principal", "")
                    if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
                        findings.append(Finding(
                            rule_id="CIS-LAMBDA-1",
                            title=f"Lambda '{fname}' is publicly accessible",
                            description=f"Lambda function '{fname}' has a resource policy "
                                        "that allows invocation by anyone.",
                            severity=Severity.HIGH.value,
                            service="Lambda",
                            resource_type="AWS::Lambda::Function",
                            resource_id=fname,
                            resource_arn=fn.get("FunctionArn"),
                            compliance_frameworks=["CIS", "SOC2"],
                        ))
                        break
            except (ValueError, KeyError):
                pass
    return findings


@cis_rule("CIS-LAMBDA-2", "Ensure Lambda functions use supported runtimes")
def check_lambda_runtime(session: boto3.Session, region: str) -> list[Finding]:
    """Lambda functions should use actively supported runtimes."""
    findings: list[Finding] = []
    lam = session.client("lambda", region_name=region)
    functions = _safe_call(lam.list_functions, default={})

    deprecated_runtimes = {
        "python2.7", "python3.6", "python3.7",
        "nodejs10.x", "nodejs12.x", "nodejs14.x",
        "dotnetcore2.1", "dotnetcore3.1",
        "ruby2.5", "ruby2.7",
        "java8",
    }

    for fn in (functions or {}).get("Functions", []):
        runtime = fn.get("Runtime", "")
        if runtime in deprecated_runtimes:
            findings.append(Finding(
                rule_id="CIS-LAMBDA-2",
                title=f"Lambda '{fn['FunctionName']}' uses deprecated runtime: {runtime}",
                description=f"Lambda function '{fn['FunctionName']}' uses runtime '{runtime}' "
                            "which is deprecated and no longer receives security updates.",
                severity=Severity.MEDIUM.value,
                service="Lambda",
                resource_type="AWS::Lambda::Function",
                resource_id=fn["FunctionName"],
                compliance_frameworks=["CIS"],
            ))
    return findings


# ============================================================================
# GuardDuty / Config / SNS / ELB Rules
# ============================================================================

@cis_rule("CIS-GD-1", "Ensure GuardDuty is enabled")
def check_guardduty_enabled(session: boto3.Session, region: str) -> list[Finding]:
    """GuardDuty should be enabled in the account."""
    findings: list[Finding] = []
    gd = session.client("guardduty", region_name=region)
    detectors = _safe_call(gd.list_detectors, default={})

    if not (detectors or {}).get("DetectorIds"):
        findings.append(Finding(
            rule_id="CIS-GD-1",
            title="GuardDuty is not enabled",
            description="AWS GuardDuty is not enabled in this region. GuardDuty provides "
                        "intelligent threat detection.",
            severity=Severity.HIGH.value,
            service="GuardDuty",
            resource_type="AWS::GuardDuty::Detector",
            resource_id="guardduty",
            compliance_frameworks=["CIS", "SOC2", "HIPAA"],
        ))
    return findings


@cis_rule("CIS-CONFIG-1", "Ensure AWS Config is enabled in all regions")
def check_config_enabled(session: boto3.Session, region: str) -> list[Finding]:
    """AWS Config should be recording in all regions."""
    findings: list[Finding] = []
    config = session.client("config", region_name=region)
    recorders = _safe_call(config.describe_configuration_recorders, default={})
    status = _safe_call(config.describe_configuration_recorder_status, default={})

    if not (recorders or {}).get("ConfigurationRecorders"):
        findings.append(Finding(
            rule_id="CIS-CONFIG-1",
            title="AWS Config is not enabled",
            description="AWS Config is not configured in this region.",
            severity=Severity.HIGH.value,
            service="Config",
            resource_type="AWS::Config::ConfigurationRecorder",
            resource_id="config-recorder",
            compliance_frameworks=["CIS", "SOC2", "HIPAA"],
        ))
    else:
        for s in (status or {}).get("ConfigurationRecordersStatus", []):
            if not s.get("recording", False):
                findings.append(Finding(
                    rule_id="CIS-CONFIG-1",
                    title=f"AWS Config recorder '{s['name']}' is not recording",
                    description=f"Config recorder '{s['name']}' is not actively recording.",
                    severity=Severity.HIGH.value,
                    service="Config",
                    resource_type="AWS::Config::ConfigurationRecorder",
                    resource_id=s["name"],
                    compliance_frameworks=["CIS", "SOC2"],
                ))
    return findings


@cis_rule("CIS-SNS-1", "Ensure SNS topics do not allow public publishing")
def check_sns_public(session: boto3.Session, region: str) -> list[Finding]:
    """SNS topic policies should not allow public access."""
    findings: list[Finding] = []
    sns = session.client("sns", region_name=region)
    topics = _safe_call(sns.list_topics, default={})

    import json as _json
    for topic in (topics or {}).get("Topics", []):
        arn = topic["TopicArn"]
        attrs = _safe_call(sns.get_topic_attributes, TopicArn=arn, default=None)
        if attrs:
            policy_str = attrs.get("Attributes", {}).get("Policy", "{}")
            try:
                policy = _json.loads(policy_str)
                for stmt in policy.get("Statement", []):
                    principal = stmt.get("Principal", "")
                    if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
                        if stmt.get("Effect") == "Allow":
                            findings.append(Finding(
                                rule_id="CIS-SNS-1",
                                title=f"SNS topic allows public access",
                                description=f"SNS topic '{arn}' has a policy allowing public access.",
                                severity=Severity.HIGH.value,
                                service="SNS",
                                resource_type="AWS::SNS::Topic",
                                resource_id=arn,
                                compliance_frameworks=["CIS"],
                            ))
                            break
            except (ValueError, KeyError):
                pass
    return findings


@cis_rule("CIS-ELB-1", "Ensure ELB access logging is enabled")
def check_elb_logging(session: boto3.Session, region: str) -> list[Finding]:
    """Elastic Load Balancers should have access logging enabled."""
    findings: list[Finding] = []
    elbv2 = session.client("elbv2", region_name=region)
    lbs = _safe_call(elbv2.describe_load_balancers, default={})

    for lb in (lbs or {}).get("LoadBalancers", []):
        lb_arn = lb["LoadBalancerArn"]
        attrs = _safe_call(
            elbv2.describe_load_balancer_attributes,
            LoadBalancerArn=lb_arn,
            default={},
        )
        logging_enabled = False
        for attr in (attrs or {}).get("Attributes", []):
            if attr.get("Key") == "access_logs.s3.enabled":
                logging_enabled = attr.get("Value") == "true"
                break

        if not logging_enabled:
            findings.append(Finding(
                rule_id="CIS-ELB-1",
                title=f"ELB '{lb['LoadBalancerName']}' access logging disabled",
                description=f"Load balancer '{lb['LoadBalancerName']}' does not have "
                            "access logging enabled.",
                severity=Severity.MEDIUM.value,
                service="ELB",
                resource_type="AWS::ElasticLoadBalancingV2::LoadBalancer",
                resource_id=lb["LoadBalancerName"],
                resource_arn=lb_arn,
                compliance_frameworks=["CIS", "SOC2"],
            ))
    return findings


@cis_rule("CIS-ELB-2", "Ensure ELB uses HTTPS/TLS listeners")
def check_elb_https(session: boto3.Session, region: str) -> list[Finding]:
    """ELB listeners should use HTTPS/TLS, not plain HTTP."""
    findings: list[Finding] = []
    elbv2 = session.client("elbv2", region_name=region)
    lbs = _safe_call(elbv2.describe_load_balancers, default={})

    for lb in (lbs or {}).get("LoadBalancers", []):
        listeners = _safe_call(
            elbv2.describe_listeners,
            LoadBalancerArn=lb["LoadBalancerArn"],
            default={},
        )
        for listener in (listeners or {}).get("Listeners", []):
            if listener.get("Protocol") == "HTTP":
                findings.append(Finding(
                    rule_id="CIS-ELB-2",
                    title=f"ELB '{lb['LoadBalancerName']}' has HTTP listener on port {listener.get('Port')}",
                    description=f"Load balancer '{lb['LoadBalancerName']}' has an unencrypted "
                                f"HTTP listener on port {listener.get('Port')}.",
                    severity=Severity.HIGH.value,
                    service="ELB",
                    resource_type="AWS::ElasticLoadBalancingV2::Listener",
                    resource_id=lb["LoadBalancerName"],
                    compliance_frameworks=["CIS", "SOC2", "HIPAA"],
                ))
    return findings


@cis_rule("CIS-EFS-1", "Ensure EFS file systems are encrypted")
def check_efs_encryption(session: boto3.Session, region: str) -> list[Finding]:
    """EFS file systems should have encryption at rest enabled."""
    findings: list[Finding] = []
    efs = session.client("efs", region_name=region)
    filesystems = _safe_call(efs.describe_file_systems, default={})

    for fs in (filesystems or {}).get("FileSystems", []):
        if not fs.get("Encrypted", False):
            findings.append(Finding(
                rule_id="CIS-EFS-1",
                title=f"EFS '{fs['FileSystemId']}' is not encrypted",
                description=f"EFS file system '{fs['FileSystemId']}' does not have "
                            "encryption at rest enabled.",
                severity=Severity.HIGH.value,
                service="EFS",
                resource_type="AWS::EFS::FileSystem",
                resource_id=fs["FileSystemId"],
                compliance_frameworks=["CIS", "HIPAA"],
            ))
    return findings


@cis_rule("CIS-IAM-ADMIN-1", "Ensure no IAM user has AdministratorAccess policy")
def check_admin_access(session: boto3.Session, region: str) -> list[Finding]:
    """IAM users should not have AdministratorAccess attached directly."""
    findings: list[Finding] = []
    iam = session.client("iam", region_name=region)
    users = _safe_call(iam.list_users, default={})

    for user in (users or {}).get("Users", []):
        username = user["UserName"]
        attached = _safe_call(
            iam.list_attached_user_policies, UserName=username, default={}
        )
        for policy in (attached or {}).get("AttachedPolicies", []):
            if policy.get("PolicyName") == "AdministratorAccess":
                findings.append(Finding(
                    rule_id="CIS-IAM-ADMIN-1",
                    title=f"User '{username}' has AdministratorAccess policy",
                    description=f"IAM user '{username}' has the AdministratorAccess managed "
                                "policy directly attached. Use role-based access instead.",
                    severity=Severity.HIGH.value,
                    service="IAM",
                    resource_type="AWS::IAM::User",
                    resource_id=username,
                    compliance_frameworks=["CIS", "SOC2"],
                    remediation=RemediationAction(
                        action_id="detach_admin_policy",
                        description=f"Detach AdministratorAccess from user {username}",
                        service="IAM",
                        api_call="iam:DetachUserPolicy",
                        parameters={"UserName": username},
                        difficulty=RemediationDifficulty.MODERATE,
                    ),
                ))
    return findings


@cis_rule("CIS-IAM-INLINE-1", "Ensure IAM policies with wildcard actions are flagged")
def check_wildcard_policies(session: boto3.Session, region: str) -> list[Finding]:
    """IAM policies should not use Action: * with Resource: *."""
    findings: list[Finding] = []
    iam = session.client("iam", region_name=region)
    policies = _safe_call(iam.list_policies, Scope="Local", default={})

    import json as _json
    for policy in (policies or {}).get("Policies", []):
        version_id = policy.get("DefaultVersionId", "v1")
        pol_ver = _safe_call(
            iam.get_policy_version,
            PolicyArn=policy["Arn"],
            VersionId=version_id,
            default=None,
        )
        if not pol_ver:
            continue
        doc = pol_ver.get("PolicyVersion", {}).get("Document", {})
        if isinstance(doc, str):
            try:
                import urllib.parse
                doc = _json.loads(urllib.parse.unquote(doc))
            except (ValueError, KeyError):
                continue
        for stmt in doc.get("Statement", []):
            if stmt.get("Effect") != "Allow":
                continue
            actions = stmt.get("Action", [])
            resources = stmt.get("Resource", [])
            if isinstance(actions, str):
                actions = [actions]
            if isinstance(resources, str):
                resources = [resources]
            if "*" in actions and "*" in resources:
                findings.append(Finding(
                    rule_id="CIS-IAM-INLINE-1",
                    title=f"Policy '{policy['PolicyName']}' grants full wildcard access",
                    description=f"Customer managed policy '{policy['PolicyName']}' has a "
                                "statement with Action: * and Resource: * which is overly permissive.",
                    severity=Severity.CRITICAL.value,
                    service="IAM",
                    resource_type="AWS::IAM::Policy",
                    resource_id=policy["PolicyName"],
                    resource_arn=policy["Arn"],
                    compliance_frameworks=["CIS", "SOC2", "HIPAA"],
                ))
                break
    return findings


# ============================================================================
# Additional Rules (to exceed 50)
# ============================================================================

@cis_rule("CIS-RDS-5", "Ensure RDS instances use SSL/TLS for connections")
def check_rds_ssl(session: boto3.Session, region: str) -> list[Finding]:
    """RDS instances should enforce SSL for client connections."""
    findings: list[Finding] = []
    rds = session.client("rds", region_name=region)
    dbs = _safe_call(rds.describe_db_instances, default={})

    for db in (dbs or {}).get("DBInstances", []):
        params = db.get("DBParameterGroups", [])
        if all(pg.get("DBParameterGroupName", "").startswith("default.") for pg in params):
            findings.append(Finding(
                rule_id="CIS-RDS-5",
                title=f"RDS '{db['DBInstanceIdentifier']}' may not enforce SSL",
                description=f"RDS instance '{db['DBInstanceIdentifier']}' uses default "
                            "parameter group which may not enforce SSL connections.",
                severity=Severity.HIGH.value,
                service="RDS",
                resource_type="AWS::RDS::DBInstance",
                resource_id=db["DBInstanceIdentifier"],
                compliance_frameworks=["CIS", "HIPAA"],
            ))
    return findings


@cis_rule("CIS-EC2-4", "Ensure EBS default encryption is enabled")
def check_ebs_default_encryption(session: boto3.Session, region: str) -> list[Finding]:
    """EBS default encryption should be enabled at the account level."""
    findings: list[Finding] = []
    ec2 = session.client("ec2", region_name=region)
    enc = _safe_call(ec2.get_ebs_encryption_by_default, default=None)
    if enc and not enc.get("EbsEncryptionByDefault", False):
        findings.append(Finding(
            rule_id="CIS-EC2-4",
            title="EBS default encryption is not enabled",
            description="Account-level EBS default encryption is not enabled. "
                        "New volumes will not be automatically encrypted.",
            severity=Severity.MEDIUM.value,
            service="EC2",
            resource_type="AWS::EC2::Volume",
            resource_id="ebs-default-encryption",
            compliance_frameworks=["CIS", "HIPAA"],
        ))
    return findings


@cis_rule("CIS-LAMBDA-3", "Ensure Lambda functions have tracing enabled")
def check_lambda_tracing(session: boto3.Session, region: str) -> list[Finding]:
    """Lambda functions should have X-Ray tracing enabled."""
    findings: list[Finding] = []
    lam = session.client("lambda", region_name=region)
    functions = _safe_call(lam.list_functions, default={})

    for fn in (functions or {}).get("Functions", []):
        tracing = fn.get("TracingConfig", {})
        if tracing.get("Mode") != "Active":
            findings.append(Finding(
                rule_id="CIS-LAMBDA-3",
                title=f"Lambda '{fn['FunctionName']}' tracing not active",
                description=f"Lambda function '{fn['FunctionName']}' does not have "
                            "X-Ray active tracing enabled.",
                severity=Severity.LOW.value,
                service="Lambda",
                resource_type="AWS::Lambda::Function",
                resource_id=fn["FunctionName"],
                compliance_frameworks=["CIS"],
            ))
    return findings
