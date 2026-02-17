"""
LocalStack Digital Twin Manager.

Manages the lifecycle of a LocalStack environment that mirrors production
AWS resources for safe remediation testing.
"""

from __future__ import annotations

import logging
import time
from typing import Any

import boto3
import httpx
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


class DigitalTwinManager:
    """
    Manages a LocalStack instance as a digital twin of the production
    AWS environment for safe RL agent training and remediation testing.
    """

    def __init__(
        self,
        endpoint_url: str = "http://localhost:4566",
        region: str = "us-east-1",
    ) -> None:
        self.endpoint_url = endpoint_url
        self.region = region
        self._session: boto3.Session | None = None

    @property
    def session(self) -> boto3.Session:
        """Lazily create a boto3 session for LocalStack."""
        if self._session is None:
            self._session = boto3.Session(
                aws_access_key_id="test",
                aws_secret_access_key="test",
                region_name=self.region,
            )
        return self._session

    def client(self, service: str) -> Any:
        """Get a boto3 client pointing at LocalStack."""
        return self.session.client(
            service,
            endpoint_url=self.endpoint_url,
            region_name=self.region,
        )

    def is_healthy(self) -> bool:
        """Check if LocalStack is running and healthy."""
        try:
            resp = httpx.get(f"{self.endpoint_url}/_localstack/health", timeout=5.0)
            if resp.status_code == 200:
                data = resp.json()
                services = data.get("services", {})
                # Check key services are available
                required = ["s3", "iam", "ec2", "sts"]
                return all(
                    services.get(svc, "") in ("running", "available", "ready")
                    for svc in required
                )
        except Exception as e:
            logger.debug("LocalStack health check failed: %s", e)
        return False

    def wait_until_ready(self, timeout: int = 60, poll_interval: float = 2.0) -> bool:
        """Wait until LocalStack is healthy."""
        start = time.time()
        while time.time() - start < timeout:
            if self.is_healthy():
                logger.info("LocalStack is ready")
                return True
            time.sleep(poll_interval)
        logger.error("LocalStack did not become ready within %ds", timeout)
        return False

    def reset(self) -> None:
        """Reset the LocalStack environment to a clean state."""
        logger.info("Resetting LocalStack digital twin...")

        # Delete all S3 buckets
        s3 = self.client("s3")
        try:
            buckets = s3.list_buckets().get("Buckets", [])
            for bucket in buckets:
                name = bucket["Name"]
                try:
                    # Delete all objects first
                    objects = s3.list_objects_v2(Bucket=name).get("Contents", [])
                    if objects:
                        s3.delete_objects(
                            Bucket=name,
                            Delete={"Objects": [{"Key": o["Key"]} for o in objects]},
                        )
                    s3.delete_bucket(Bucket=name)
                except ClientError:
                    pass
        except ClientError:
            pass

        # Delete all IAM users (except root-like)
        iam = self.client("iam")
        try:
            users = iam.list_users().get("Users", [])
            for user in users:
                username = user["UserName"]
                try:
                    # Detach policies
                    policies = iam.list_attached_user_policies(
                        UserName=username
                    ).get("AttachedPolicies", [])
                    for pol in policies:
                        iam.detach_user_policy(
                            UserName=username, PolicyArn=pol["PolicyArn"]
                        )
                    # Delete access keys
                    keys = iam.list_access_keys(UserName=username).get(
                        "AccessKeyMetadata", []
                    )
                    for key in keys:
                        iam.delete_access_key(
                            UserName=username, AccessKeyId=key["AccessKeyId"]
                        )
                    iam.delete_user(UserName=username)
                except ClientError:
                    pass
        except ClientError:
            pass

        logger.info("Digital twin reset complete")

    def setup_vulnerable_environment(self) -> dict[str, Any]:
        """
        Create a deliberately vulnerable environment for RL training.

        Returns a manifest of created resources.
        """
        logger.info("Setting up vulnerable training environment...")
        manifest: dict[str, list[str]] = {
            "buckets": [],
            "security_groups": [],
            "users": [],
        }

        s3 = self.client("s3")
        ec2 = self.client("ec2")
        iam = self.client("iam")

        # -- S3: Create unencrypted, public-accessible buckets --
        for i in range(3):
            bucket_name = f"sentinel-vulnerable-bucket-{i}"
            try:
                s3.create_bucket(Bucket=bucket_name)
                manifest["buckets"].append(bucket_name)
            except ClientError:
                pass

        # -- EC2: Create security groups with open SSH/RDP --
        try:
            vpc_resp = ec2.describe_vpcs()
            vpcs = vpc_resp.get("Vpcs", [])
            vpc_id = vpcs[0]["VpcId"] if vpcs else None

            if vpc_id:
                # Open SSH
                sg_ssh = ec2.create_security_group(
                    GroupName="sentinel-open-ssh",
                    Description="Vulnerable SG with open SSH",
                    VpcId=vpc_id,
                )
                sg_id = sg_ssh["GroupId"]
                ec2.authorize_security_group_ingress(
                    GroupId=sg_id,
                    IpPermissions=[{
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    }],
                )
                manifest["security_groups"].append(sg_id)

                # Open RDP
                sg_rdp = ec2.create_security_group(
                    GroupName="sentinel-open-rdp",
                    Description="Vulnerable SG with open RDP",
                    VpcId=vpc_id,
                )
                sg_rdp_id = sg_rdp["GroupId"]
                ec2.authorize_security_group_ingress(
                    GroupId=sg_rdp_id,
                    IpPermissions=[{
                        "IpProtocol": "tcp",
                        "FromPort": 3389,
                        "ToPort": 3389,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    }],
                )
                manifest["security_groups"].append(sg_rdp_id)

                # Open all ports
                sg_all = ec2.create_security_group(
                    GroupName="sentinel-open-all",
                    Description="Vulnerable SG with all ports open",
                    VpcId=vpc_id,
                )
                sg_all_id = sg_all["GroupId"]
                ec2.authorize_security_group_ingress(
                    GroupId=sg_all_id,
                    IpPermissions=[{
                        "IpProtocol": "-1",
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    }],
                )
                manifest["security_groups"].append(sg_all_id)
        except ClientError as e:
            logger.warning("EC2 setup error: %s", e)

        # -- IAM: Create users without MFA, with direct policies --
        for i in range(3):
            username = f"sentinel-vulnerable-user-{i}"
            try:
                iam.create_user(UserName=username)
                iam.create_access_key(UserName=username)
                # Attach admin policy directly
                try:
                    iam.attach_user_policy(
                        UserName=username,
                        PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess",
                    )
                except ClientError:
                    pass
                manifest["users"].append(username)
            except ClientError:
                pass

        logger.info("Vulnerable environment created: %s", manifest)
        return manifest
