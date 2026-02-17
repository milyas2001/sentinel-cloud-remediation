"""
Production-to-LocalStack mirroring.

Copies the configuration state (not data) of production AWS resources
into a LocalStack digital twin for safe remediation testing.
"""

from __future__ import annotations

import logging
from typing import Any

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


class ProductionMirror:
    """
    Mirrors production AWS resource configurations to LocalStack.

    Only configuration metadata is copied -- no customer data is transferred.
    Supports: S3 buckets, IAM users/policies, EC2 security groups, VPCs.
    """

    def __init__(
        self,
        production_profile: str = "default",
        production_region: str = "us-east-1",
        localstack_endpoint: str = "http://localhost:4566",
    ) -> None:
        self.prod_session = boto3.Session(
            profile_name=production_profile,
            region_name=production_region,
        )
        self.prod_region = production_region

        self.ls_session = boto3.Session(
            aws_access_key_id="test",
            aws_secret_access_key="test",
            region_name=production_region,
        )
        self.ls_endpoint = localstack_endpoint

    def _ls_client(self, service: str) -> Any:
        """Get a LocalStack client."""
        return self.ls_session.client(
            service,
            endpoint_url=self.ls_endpoint,
            region_name=self.prod_region,
        )

    def mirror_all(self) -> dict[str, int]:
        """Mirror all supported resource types."""
        results: dict[str, int] = {}
        results["s3_buckets"] = self._mirror_s3_buckets()
        results["iam_users"] = self._mirror_iam_users()
        results["security_groups"] = self._mirror_security_groups()
        results["vpcs"] = self._mirror_vpcs()
        logger.info("Mirror complete: %s", results)
        return results

    def _mirror_s3_buckets(self) -> int:
        """Mirror S3 bucket configurations."""
        count = 0
        prod_s3 = self.prod_session.client("s3", region_name=self.prod_region)
        ls_s3 = self._ls_client("s3")

        try:
            buckets = prod_s3.list_buckets().get("Buckets", [])
        except ClientError as e:
            logger.error("Failed to list production S3 buckets: %s", e)
            return 0

        for bucket in buckets:
            name = bucket["Name"]
            try:
                # Create bucket in LocalStack
                try:
                    ls_s3.create_bucket(Bucket=name)
                except ClientError:
                    pass  # Bucket may already exist

                # Mirror versioning
                try:
                    versioning = prod_s3.get_bucket_versioning(Bucket=name)
                    status = versioning.get("Status")
                    if status:
                        ls_s3.put_bucket_versioning(
                            Bucket=name,
                            VersioningConfiguration={"Status": status},
                        )
                except ClientError:
                    pass

                # Mirror encryption
                try:
                    enc = prod_s3.get_bucket_encryption(Bucket=name)
                    rules = enc.get("ServerSideEncryptionConfiguration", {})
                    if rules:
                        ls_s3.put_bucket_encryption(
                            Bucket=name,
                            ServerSideEncryptionConfiguration=rules,
                        )
                except ClientError:
                    pass  # No encryption configured

                # Mirror public access block
                try:
                    pab = prod_s3.get_public_access_block(Bucket=name)
                    config = pab.get("PublicAccessBlockConfiguration", {})
                    if config:
                        ls_s3.put_public_access_block(
                            Bucket=name,
                            PublicAccessBlockConfiguration=config,
                        )
                except ClientError:
                    pass

                count += 1
                logger.debug("Mirrored S3 bucket: %s", name)
            except Exception as e:
                logger.warning("Failed to mirror bucket %s: %s", name, e)

        return count

    def _mirror_iam_users(self) -> int:
        """Mirror IAM user configurations (no credentials)."""
        count = 0
        prod_iam = self.prod_session.client("iam", region_name=self.prod_region)
        ls_iam = self._ls_client("iam")

        try:
            users = prod_iam.list_users().get("Users", [])
        except ClientError as e:
            logger.error("Failed to list production IAM users: %s", e)
            return 0

        for user in users:
            username = user["UserName"]
            try:
                # Create user in LocalStack
                try:
                    ls_iam.create_user(UserName=username)
                except ClientError:
                    pass

                # Mirror attached policies
                try:
                    policies = prod_iam.list_attached_user_policies(
                        UserName=username
                    ).get("AttachedPolicies", [])
                    for pol in policies:
                        try:
                            ls_iam.attach_user_policy(
                                UserName=username,
                                PolicyArn=pol["PolicyArn"],
                            )
                        except ClientError:
                            pass
                except ClientError:
                    pass

                count += 1
                logger.debug("Mirrored IAM user: %s", username)
            except Exception as e:
                logger.warning("Failed to mirror user %s: %s", username, e)

        return count

    def _mirror_security_groups(self) -> int:
        """Mirror EC2 security group configurations."""
        count = 0
        prod_ec2 = self.prod_session.client("ec2", region_name=self.prod_region)
        ls_ec2 = self._ls_client("ec2")

        try:
            sgs = prod_ec2.describe_security_groups().get("SecurityGroups", [])
        except ClientError as e:
            logger.error("Failed to list production security groups: %s", e)
            return 0

        for sg in sgs:
            if sg.get("GroupName") == "default":
                continue  # Skip default SGs

            try:
                # Find or create a VPC in LocalStack
                ls_vpcs = ls_ec2.describe_vpcs().get("Vpcs", [])
                vpc_id = ls_vpcs[0]["VpcId"] if ls_vpcs else None

                if not vpc_id:
                    vpc_resp = ls_ec2.create_vpc(CidrBlock="10.0.0.0/16")
                    vpc_id = vpc_resp["Vpc"]["VpcId"]

                # Create security group
                try:
                    sg_resp = ls_ec2.create_security_group(
                        GroupName=sg["GroupName"],
                        Description=sg.get("Description", "Mirrored SG"),
                        VpcId=vpc_id,
                    )
                    new_sg_id = sg_resp["GroupId"]

                    # Mirror ingress rules
                    if sg.get("IpPermissions"):
                        try:
                            ls_ec2.authorize_security_group_ingress(
                                GroupId=new_sg_id,
                                IpPermissions=sg["IpPermissions"],
                            )
                        except ClientError:
                            pass

                    count += 1
                    logger.debug("Mirrored security group: %s", sg["GroupName"])
                except ClientError as e:
                    if "already exists" not in str(e).lower():
                        logger.debug("SG mirror error: %s", e)

            except Exception as e:
                logger.warning("Failed to mirror SG %s: %s", sg.get("GroupName"), e)

        return count

    def _mirror_vpcs(self) -> int:
        """Mirror VPC configurations."""
        count = 0
        prod_ec2 = self.prod_session.client("ec2", region_name=self.prod_region)
        ls_ec2 = self._ls_client("ec2")

        try:
            vpcs = prod_ec2.describe_vpcs().get("Vpcs", [])
        except ClientError:
            return 0

        for vpc in vpcs:
            if vpc.get("IsDefault", False):
                continue
            try:
                cidr = vpc.get("CidrBlock", "10.0.0.0/16")
                ls_ec2.create_vpc(CidrBlock=cidr)
                count += 1
            except ClientError:
                pass

        return count
