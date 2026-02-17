"""
Blast Radius Predictor.

High-level interface for predicting the blast radius of a remediation
action using the GNN model and resource dependency graph.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import numpy as np
import torch

from sentinel.blast.gnn import BlastRadiusGNN
from sentinel.blast.graph import CloudResourceGraph

logger = logging.getLogger(__name__)


class BlastRadiusPredictor:
    """
    Predicts the blast radius of remediation actions.

    Combines:
    1. Resource dependency graph construction
    2. GNN inference for impact prediction
    3. Heuristic scoring for interpretability
    """

    # Risk thresholds
    LOW_RISK = 0.3
    MEDIUM_RISK = 0.6
    HIGH_RISK = 0.8

    def __init__(
        self,
        model_path: str | Path | None = None,
        graph: CloudResourceGraph | None = None,
    ) -> None:
        self.gnn: BlastRadiusGNN | None = None
        self.graph = graph

        if model_path and Path(model_path).exists():
            self.gnn = BlastRadiusGNN.load(model_path)
            logger.info("Loaded GNN model from %s", model_path)
        else:
            # Use fresh model (untrained -- predictions via heuristics)
            self.gnn = BlastRadiusGNN()
            logger.info("Using fresh GNN model (heuristic mode)")

    def predict(
        self,
        resource_id: str,
        action_type: str,
    ) -> BlastRadiusPrediction:
        """
        Predict the blast radius of a remediation action on a resource.

        Args:
            resource_id: The target resource identifier.
            action_type: Type of remediation action.

        Returns:
            BlastRadiusPrediction with risk score and affected resources.
        """
        # Get dependency graph data
        if self.graph is None:
            return self._heuristic_prediction(resource_id, action_type)

        # Find neighbors in dependency graph
        affected_resources = self.graph.get_neighbors(resource_id, depth=3)
        dependency_count = len(affected_resources)

        # GNN prediction
        gnn_score = 0.0
        node_impacts: list[float] = []
        if self.gnn is not None:
            try:
                pyg_data = self.graph.to_pyg_data()
                result = self.gnn.predict_blast_radius(pyg_data)
                gnn_score = result["blast_radius_score"]
                node_impacts = result["node_impact_scores"]
            except Exception as e:
                logger.warning("GNN prediction failed, using heuristic: %s", e)

        # Combine GNN score with heuristic
        heuristic_score = self._compute_heuristic_score(
            resource_id, action_type, dependency_count
        )

        # Weighted combination (favor GNN when trained)
        if gnn_score > 0:
            combined_score = 0.7 * gnn_score + 0.3 * heuristic_score
        else:
            combined_score = heuristic_score

        # Determine risk level
        if combined_score >= self.HIGH_RISK:
            risk_level = "HIGH"
        elif combined_score >= self.MEDIUM_RISK:
            risk_level = "MEDIUM"
        elif combined_score >= self.LOW_RISK:
            risk_level = "LOW"
        else:
            risk_level = "MINIMAL"

        # Identify critical dependencies
        critical_deps = [
            r for r in affected_resources
            if self.graph.graph.nodes.get(r, {}).get("is_critical", False)
        ]

        return BlastRadiusPrediction(
            resource_id=resource_id,
            action_type=action_type,
            blast_radius_score=combined_score,
            risk_level=risk_level,
            affected_resources=list(affected_resources),
            critical_dependencies=critical_deps,
            dependency_count=dependency_count,
            gnn_score=gnn_score,
            heuristic_score=heuristic_score,
            recommendation=self._get_recommendation(risk_level, action_type),
        )

    def _heuristic_prediction(
        self, resource_id: str, action_type: str
    ) -> BlastRadiusPrediction:
        """Fallback heuristic when no graph is available."""
        # Action risk scores
        action_risks: dict[str, float] = {
            "RESTRICT_SG_SSH": 0.4,
            "RESTRICT_SG_RDP": 0.4,
            "RESTRICT_SG_ALL": 0.7,
            "ENABLE_S3_ENCRYPTION": 0.1,
            "ENABLE_S3_VERSIONING": 0.1,
            "BLOCK_S3_PUBLIC_ACCESS": 0.3,
            "DISABLE_ACCESS_KEY": 0.5,
            "DETACH_USER_POLICY": 0.6,
            "ENFORCE_IMDSV2": 0.2,
            "DISABLE_RDS_PUBLIC": 0.5,
            "ENABLE_CLOUDTRAIL": 0.1,
            "ENABLE_VPC_FLOW_LOGS": 0.1,
            "ENABLE_KEY_ROTATION": 0.1,
            "RESTRICT_DEFAULT_SG": 0.5,
        }

        score = action_risks.get(action_type, 0.3)

        if score >= self.HIGH_RISK:
            risk_level = "HIGH"
        elif score >= self.MEDIUM_RISK:
            risk_level = "MEDIUM"
        elif score >= self.LOW_RISK:
            risk_level = "LOW"
        else:
            risk_level = "MINIMAL"

        return BlastRadiusPrediction(
            resource_id=resource_id,
            action_type=action_type,
            blast_radius_score=score,
            risk_level=risk_level,
            affected_resources=[],
            critical_dependencies=[],
            dependency_count=0,
            gnn_score=0.0,
            heuristic_score=score,
            recommendation=self._get_recommendation(risk_level, action_type),
        )

    def _compute_heuristic_score(
        self,
        resource_id: str,
        action_type: str,
        dependency_count: int,
    ) -> float:
        """Compute heuristic blast radius score."""
        # Base score from dependency count
        dep_score = min(dependency_count / 20.0, 1.0)

        # Action severity multiplier
        action_multipliers: dict[str, float] = {
            "RESTRICT_SG_SSH": 0.6,
            "RESTRICT_SG_ALL": 0.9,
            "DISABLE_ACCESS_KEY": 0.7,
            "DETACH_USER_POLICY": 0.8,
            "ENABLE_S3_ENCRYPTION": 0.2,
            "BLOCK_S3_PUBLIC_ACCESS": 0.4,
            "DISABLE_RDS_PUBLIC": 0.6,
        }
        multiplier = action_multipliers.get(action_type, 0.5)

        # Check if resource is critical
        if self.graph and resource_id in self.graph.graph:
            is_critical = self.graph.graph.nodes[resource_id].get("is_critical", False)
            if is_critical:
                multiplier *= 1.5

        return min(dep_score * multiplier, 1.0)

    @staticmethod
    def _get_recommendation(risk_level: str, action_type: str) -> str:
        """Generate a human-readable recommendation."""
        recommendations = {
            "MINIMAL": "Safe to proceed. Low impact expected.",
            "LOW": "Proceed with standard monitoring. Minor impact possible.",
            "MEDIUM": "Test in digital twin first. Monitor closely after execution.",
            "HIGH": "Execute in digital twin only. Requires manual approval for production.",
        }
        return recommendations.get(risk_level, "Review required before proceeding.")


class BlastRadiusPrediction:
    """Result of a blast radius prediction."""

    def __init__(
        self,
        resource_id: str,
        action_type: str,
        blast_radius_score: float,
        risk_level: str,
        affected_resources: list[str],
        critical_dependencies: list[str],
        dependency_count: int,
        gnn_score: float,
        heuristic_score: float,
        recommendation: str,
    ) -> None:
        self.resource_id = resource_id
        self.action_type = action_type
        self.blast_radius_score = blast_radius_score
        self.risk_level = risk_level
        self.affected_resources = affected_resources
        self.critical_dependencies = critical_dependencies
        self.dependency_count = dependency_count
        self.gnn_score = gnn_score
        self.heuristic_score = heuristic_score
        self.recommendation = recommendation

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource_id": self.resource_id,
            "action_type": self.action_type,
            "blast_radius_score": self.blast_radius_score,
            "risk_level": self.risk_level,
            "affected_resources": self.affected_resources,
            "critical_dependencies": self.critical_dependencies,
            "dependency_count": self.dependency_count,
            "gnn_score": self.gnn_score,
            "heuristic_score": self.heuristic_score,
            "recommendation": self.recommendation,
        }
