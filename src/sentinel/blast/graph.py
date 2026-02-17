"""
Cloud Resource Dependency Graph Builder.

Constructs a directed graph of AWS resource dependencies using NetworkX,
then converts to PyTorch Geometric format for GNN inference.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

import networkx as nx
import numpy as np
import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)

# Node feature dimensions
NODE_FEATURE_DIM = 16


@dataclass
class ResourceNode:
    """A node in the resource dependency graph."""
    resource_id: str
    resource_type: str
    service: str
    region: str = "us-east-1"
    properties: dict[str, Any] = field(default_factory=dict)
    is_critical: bool = False

    def to_feature_vector(self) -> np.ndarray:
        """Encode resource as a feature vector for GNN."""
        features = np.zeros(NODE_FEATURE_DIM, dtype=np.float32)

        # Service encoding (first 8 dims)
        service_map = {
            "EC2": 0, "S3": 1, "IAM": 2, "RDS": 3,
            "Lambda": 4, "VPC": 5, "ELB": 6, "CloudTrail": 7,
        }
        idx = service_map.get(self.service, 7)
        features[idx] = 1.0

        # Resource type encoding (next 4 dims)
        type_map = {
            "instance": 8, "bucket": 9, "security_group": 10,
            "database": 11, "role": 12, "function": 13, "vpc": 14,
        }
        for keyword, dim in type_map.items():
            if keyword in self.resource_type.lower():
                features[dim] = 1.0
                break

        # Criticality flag
        features[15] = 1.0 if self.is_critical else 0.0

        return features


@dataclass
class ResourceEdge:
    """An edge (dependency) in the resource graph."""
    source_id: str
    target_id: str
    relationship: str  # e.g., "uses", "attached_to", "routes_to", "depends_on"
    weight: float = 1.0


class CloudResourceGraph:
    """
    Builds a dependency graph of AWS resources.

    Discovers relationships between:
    - EC2 instances and security groups
    - EC2 instances and VPCs/subnets
    - S3 buckets and IAM policies
    - RDS instances and security groups
    - Lambda functions and IAM roles
    - ELB and target groups/instances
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
        self.graph = nx.DiGraph()
        self._nodes: dict[str, ResourceNode] = {}
        self._edges: list[ResourceEdge] = []

    def _client(self, service: str) -> Any:
        kwargs: dict[str, Any] = {"region_name": self.region}
        if self.endpoint_url:
            kwargs["endpoint_url"] = self.endpoint_url
        return self.session.client(service, **kwargs)

    def build(self) -> nx.DiGraph:
        """Build the complete resource dependency graph."""
        logger.info("Building cloud resource dependency graph...")

        self._discover_vpcs()
        self._discover_security_groups()
        self._discover_ec2_instances()
        self._discover_s3_buckets()
        self._discover_rds_instances()
        self._discover_lambda_functions()
        self._discover_iam_roles()
        self._discover_elb()

        # Build NetworkX graph
        for node_id, node in self._nodes.items():
            self.graph.add_node(
                node_id,
                resource_type=node.resource_type,
                service=node.service,
                is_critical=node.is_critical,
                features=node.to_feature_vector(),
            )

        for edge in self._edges:
            if edge.source_id in self._nodes and edge.target_id in self._nodes:
                self.graph.add_edge(
                    edge.source_id,
                    edge.target_id,
                    relationship=edge.relationship,
                    weight=edge.weight,
                )

        logger.info(
            "Graph built: %d nodes, %d edges",
            self.graph.number_of_nodes(),
            self.graph.number_of_edges(),
        )
        return self.graph

    def _add_node(self, node: ResourceNode) -> None:
        self._nodes[node.resource_id] = node

    def _add_edge(self, edge: ResourceEdge) -> None:
        self._edges.append(edge)

    def _discover_vpcs(self) -> None:
        """Discover VPC resources."""
        ec2 = self._client("ec2")
        try:
            vpcs = ec2.describe_vpcs().get("Vpcs", [])
            for vpc in vpcs:
                self._add_node(ResourceNode(
                    resource_id=vpc["VpcId"],
                    resource_type="AWS::EC2::VPC",
                    service="VPC",
                    region=self.region,
                    is_critical=True,
                    properties={"cidr": vpc.get("CidrBlock", "")},
                ))

            # Subnets
            subnets = ec2.describe_subnets().get("Subnets", [])
            for subnet in subnets:
                self._add_node(ResourceNode(
                    resource_id=subnet["SubnetId"],
                    resource_type="AWS::EC2::Subnet",
                    service="VPC",
                    region=self.region,
                ))
                self._add_edge(ResourceEdge(
                    source_id=subnet["SubnetId"],
                    target_id=subnet["VpcId"],
                    relationship="belongs_to",
                ))
        except ClientError as e:
            logger.debug("VPC discovery error: %s", e)

    def _discover_security_groups(self) -> None:
        """Discover security groups and their VPC relationships."""
        ec2 = self._client("ec2")
        try:
            sgs = ec2.describe_security_groups().get("SecurityGroups", [])
            for sg in sgs:
                self._add_node(ResourceNode(
                    resource_id=sg["GroupId"],
                    resource_type="AWS::EC2::SecurityGroup",
                    service="EC2",
                    region=self.region,
                    properties={"group_name": sg.get("GroupName", "")},
                ))
                if sg.get("VpcId"):
                    self._add_edge(ResourceEdge(
                        source_id=sg["GroupId"],
                        target_id=sg["VpcId"],
                        relationship="belongs_to",
                    ))

                # SG references in rules (cross-SG dependencies)
                for perm in sg.get("IpPermissions", []):
                    for group_pair in perm.get("UserIdGroupPairs", []):
                        ref_sg = group_pair.get("GroupId")
                        if ref_sg and ref_sg != sg["GroupId"]:
                            self._add_edge(ResourceEdge(
                                source_id=sg["GroupId"],
                                target_id=ref_sg,
                                relationship="references",
                            ))
        except ClientError as e:
            logger.debug("SG discovery error: %s", e)

    def _discover_ec2_instances(self) -> None:
        """Discover EC2 instances and their dependencies."""
        ec2 = self._client("ec2")
        try:
            reservations = ec2.describe_instances().get("Reservations", [])
            for res in reservations:
                for inst in res.get("Instances", []):
                    instance_id = inst["InstanceId"]
                    self._add_node(ResourceNode(
                        resource_id=instance_id,
                        resource_type="AWS::EC2::Instance",
                        service="EC2",
                        region=self.region,
                        is_critical=inst.get("State", {}).get("Name") == "running",
                    ))

                    # Instance -> Security Groups
                    for sg in inst.get("SecurityGroups", []):
                        self._add_edge(ResourceEdge(
                            source_id=instance_id,
                            target_id=sg["GroupId"],
                            relationship="uses",
                        ))

                    # Instance -> Subnet -> VPC
                    subnet_id = inst.get("SubnetId")
                    if subnet_id:
                        self._add_edge(ResourceEdge(
                            source_id=instance_id,
                            target_id=subnet_id,
                            relationship="deployed_in",
                        ))

                    # Instance -> IAM Role
                    iam_profile = inst.get("IamInstanceProfile", {})
                    if iam_profile.get("Arn"):
                        self._add_edge(ResourceEdge(
                            source_id=instance_id,
                            target_id=iam_profile["Arn"],
                            relationship="assumes_role",
                        ))

                    # EBS volumes
                    for bdm in inst.get("BlockDeviceMappings", []):
                        vol_id = bdm.get("Ebs", {}).get("VolumeId")
                        if vol_id:
                            self._add_node(ResourceNode(
                                resource_id=vol_id,
                                resource_type="AWS::EC2::Volume",
                                service="EC2",
                                region=self.region,
                            ))
                            self._add_edge(ResourceEdge(
                                source_id=instance_id,
                                target_id=vol_id,
                                relationship="attached_to",
                            ))
        except ClientError as e:
            logger.debug("EC2 discovery error: %s", e)

    def _discover_s3_buckets(self) -> None:
        """Discover S3 buckets."""
        s3 = self._client("s3")
        try:
            buckets = s3.list_buckets().get("Buckets", [])
            for bucket in buckets:
                self._add_node(ResourceNode(
                    resource_id=bucket["Name"],
                    resource_type="AWS::S3::Bucket",
                    service="S3",
                    region=self.region,
                ))
        except ClientError as e:
            logger.debug("S3 discovery error: %s", e)

    def _discover_rds_instances(self) -> None:
        """Discover RDS instances and their dependencies."""
        rds = self._client("rds")
        try:
            dbs = rds.describe_db_instances().get("DBInstances", [])
            for db in dbs:
                db_id = db["DBInstanceIdentifier"]
                self._add_node(ResourceNode(
                    resource_id=db_id,
                    resource_type="AWS::RDS::DBInstance",
                    service="RDS",
                    region=self.region,
                    is_critical=True,
                ))

                # RDS -> Security Groups
                for sg in db.get("VpcSecurityGroups", []):
                    self._add_edge(ResourceEdge(
                        source_id=db_id,
                        target_id=sg["VpcSecurityGroupId"],
                        relationship="uses",
                    ))

                # RDS -> Subnet Group -> Subnets
                subnet_group = db.get("DBSubnetGroup", {})
                for subnet in subnet_group.get("Subnets", []):
                    self._add_edge(ResourceEdge(
                        source_id=db_id,
                        target_id=subnet.get("SubnetIdentifier", ""),
                        relationship="deployed_in",
                    ))
        except ClientError as e:
            logger.debug("RDS discovery error: %s", e)

    def _discover_lambda_functions(self) -> None:
        """Discover Lambda functions and their dependencies."""
        lam = self._client("lambda")
        try:
            functions = lam.list_functions().get("Functions", [])
            for fn in functions:
                fname = fn["FunctionName"]
                self._add_node(ResourceNode(
                    resource_id=fname,
                    resource_type="AWS::Lambda::Function",
                    service="Lambda",
                    region=self.region,
                ))

                # Lambda -> IAM Role
                role = fn.get("Role", "")
                if role:
                    self._add_edge(ResourceEdge(
                        source_id=fname,
                        target_id=role,
                        relationship="assumes_role",
                    ))

                # Lambda -> VPC (if VPC-attached)
                vpc_config = fn.get("VpcConfig", {})
                if vpc_config.get("VpcId"):
                    self._add_edge(ResourceEdge(
                        source_id=fname,
                        target_id=vpc_config["VpcId"],
                        relationship="deployed_in",
                    ))
                    for sg_id in vpc_config.get("SecurityGroupIds", []):
                        self._add_edge(ResourceEdge(
                            source_id=fname,
                            target_id=sg_id,
                            relationship="uses",
                        ))
        except ClientError as e:
            logger.debug("Lambda discovery error: %s", e)

    def _discover_iam_roles(self) -> None:
        """Discover IAM roles."""
        iam = self._client("iam")
        try:
            roles = iam.list_roles().get("Roles", [])
            for role in roles:
                self._add_node(ResourceNode(
                    resource_id=role["Arn"],
                    resource_type="AWS::IAM::Role",
                    service="IAM",
                    region=self.region,
                    properties={"role_name": role["RoleName"]},
                ))
        except ClientError as e:
            logger.debug("IAM role discovery error: %s", e)

    def _discover_elb(self) -> None:
        """Discover Elastic Load Balancers and targets."""
        elbv2 = self._client("elbv2")
        try:
            lbs = elbv2.describe_load_balancers().get("LoadBalancers", [])
            for lb in lbs:
                lb_arn = lb["LoadBalancerArn"]
                self._add_node(ResourceNode(
                    resource_id=lb_arn,
                    resource_type="AWS::ElasticLoadBalancingV2::LoadBalancer",
                    service="ELB",
                    region=self.region,
                    is_critical=True,
                    properties={"name": lb["LoadBalancerName"]},
                ))

                # ELB -> VPC
                if lb.get("VpcId"):
                    self._add_edge(ResourceEdge(
                        source_id=lb_arn,
                        target_id=lb["VpcId"],
                        relationship="deployed_in",
                    ))

                # ELB -> Security Groups
                for sg_id in lb.get("SecurityGroups", []):
                    self._add_edge(ResourceEdge(
                        source_id=lb_arn,
                        target_id=sg_id,
                        relationship="uses",
                    ))

                # ELB -> Target Groups -> Instances
                try:
                    tgs = elbv2.describe_target_groups(
                        LoadBalancerArn=lb_arn
                    ).get("TargetGroups", [])
                    for tg in tgs:
                        targets = elbv2.describe_target_health(
                            TargetGroupArn=tg["TargetGroupArn"]
                        ).get("TargetHealthDescriptions", [])
                        for target in targets:
                            target_id = target.get("Target", {}).get("Id", "")
                            if target_id:
                                self._add_edge(ResourceEdge(
                                    source_id=lb_arn,
                                    target_id=target_id,
                                    relationship="routes_to",
                                ))
                except ClientError:
                    pass
        except ClientError as e:
            logger.debug("ELB discovery error: %s", e)

    def to_pyg_data(self) -> Any:
        """
        Convert the NetworkX graph to PyTorch Geometric Data format.

        Returns a torch_geometric.data.Data object with:
        - x: Node feature matrix [num_nodes, NODE_FEATURE_DIM]
        - edge_index: Edge connectivity [2, num_edges]
        - y: Labels (criticality flags)
        """
        import torch
        from torch_geometric.data import Data

        if self.graph.number_of_nodes() == 0:
            return Data(
                x=torch.zeros((1, NODE_FEATURE_DIM)),
                edge_index=torch.zeros((2, 0), dtype=torch.long),
            )

        # Create node ID -> index mapping
        node_list = list(self.graph.nodes())
        node_to_idx = {n: i for i, n in enumerate(node_list)}

        # Node features
        x = torch.zeros((len(node_list), NODE_FEATURE_DIM))
        y = torch.zeros(len(node_list))
        for i, node_id in enumerate(node_list):
            attrs = self.graph.nodes[node_id]
            features = attrs.get("features")
            if features is not None:
                x[i] = torch.tensor(features, dtype=torch.float32)
            y[i] = 1.0 if attrs.get("is_critical", False) else 0.0

        # Edge index
        edges = list(self.graph.edges())
        if edges:
            src = [node_to_idx[e[0]] for e in edges if e[0] in node_to_idx and e[1] in node_to_idx]
            dst = [node_to_idx[e[1]] for e in edges if e[0] in node_to_idx and e[1] in node_to_idx]
            edge_index = torch.tensor([src, dst], dtype=torch.long)
        else:
            edge_index = torch.zeros((2, 0), dtype=torch.long)

        return Data(x=x, edge_index=edge_index, y=y)

    def get_neighbors(self, resource_id: str, depth: int = 2) -> set[str]:
        """Get all resources within N hops of a given resource."""
        if resource_id not in self.graph:
            return set()

        visited = set()
        frontier = {resource_id}

        for _ in range(depth):
            next_frontier = set()
            for node in frontier:
                if node in visited:
                    continue
                visited.add(node)
                next_frontier.update(self.graph.successors(node))
                next_frontier.update(self.graph.predecessors(node))
            frontier = next_frontier - visited

        visited.discard(resource_id)
        return visited

    def get_dependency_count(self, resource_id: str) -> int:
        """Count direct + indirect dependencies of a resource."""
        return len(self.get_neighbors(resource_id, depth=3))
