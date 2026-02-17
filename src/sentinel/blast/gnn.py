"""
Graph Neural Network for Blast Radius Prediction.

Uses Graph Attention Networks (GAT) from PyTorch Geometric to predict
how far a remediation action's impact will propagate through the
resource dependency graph.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import GATConv, global_mean_pool
from torch_geometric.data import Data, Batch

from sentinel.blast.graph import NODE_FEATURE_DIM

logger = logging.getLogger(__name__)


class BlastRadiusGNN(nn.Module):
    """
    Graph Attention Network for predicting blast radius of remediation actions.

    Architecture:
    - 3 GAT layers with multi-head attention
    - Skip connections between layers
    - Global mean pooling for graph-level predictions
    - MLP head for blast radius score regression

    Input:  Graph with node features (resource properties) and edges (dependencies)
    Output: Per-node impact scores + graph-level blast radius score
    """

    def __init__(
        self,
        in_channels: int = NODE_FEATURE_DIM,
        hidden_channels: int = 64,
        out_channels: int = 32,
        num_heads: int = 4,
        dropout: float = 0.2,
    ) -> None:
        super().__init__()

        self.dropout = dropout

        # GAT Layer 1
        self.conv1 = GATConv(
            in_channels=in_channels,
            out_channels=hidden_channels,
            heads=num_heads,
            dropout=dropout,
            concat=True,
        )
        self.norm1 = nn.LayerNorm(hidden_channels * num_heads)

        # GAT Layer 2
        self.conv2 = GATConv(
            in_channels=hidden_channels * num_heads,
            out_channels=hidden_channels,
            heads=num_heads,
            dropout=dropout,
            concat=True,
        )
        self.norm2 = nn.LayerNorm(hidden_channels * num_heads)

        # GAT Layer 3
        self.conv3 = GATConv(
            in_channels=hidden_channels * num_heads,
            out_channels=out_channels,
            heads=1,
            dropout=dropout,
            concat=False,
        )
        self.norm3 = nn.LayerNorm(out_channels)

        # Skip connection projection
        self.skip_proj = nn.Linear(in_channels, hidden_channels * num_heads)

        # Node-level impact head
        self.node_head = nn.Sequential(
            nn.Linear(out_channels, 16),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(16, 1),
            nn.Sigmoid(),
        )

        # Graph-level blast radius head
        self.graph_head = nn.Sequential(
            nn.Linear(out_channels, 32),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(32, 16),
            nn.ReLU(),
            nn.Linear(16, 1),
            nn.Sigmoid(),
        )

    def forward(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor,
        batch: torch.Tensor | None = None,
    ) -> tuple[torch.Tensor, torch.Tensor]:
        """
        Forward pass.

        Args:
            x: Node feature matrix [num_nodes, in_channels]
            edge_index: Edge index [2, num_edges]
            batch: Batch vector for graph-level pooling

        Returns:
            (node_impacts, graph_blast_radius)
            - node_impacts: Per-node impact score [num_nodes, 1]
            - graph_blast_radius: Graph-level blast radius [batch_size, 1]
        """
        # Store input for skip connection
        skip = self.skip_proj(x)

        # GAT Layer 1
        h = self.conv1(x, edge_index)
        h = self.norm1(h)
        h = F.elu(h)
        h = F.dropout(h, p=self.dropout, training=self.training)

        # Skip connection
        h = h + skip

        # GAT Layer 2
        h = self.conv2(h, edge_index)
        h = self.norm2(h)
        h = F.elu(h)
        h = F.dropout(h, p=self.dropout, training=self.training)

        # GAT Layer 3
        h = self.conv3(h, edge_index)
        h = self.norm3(h)
        h = F.elu(h)

        # Node-level predictions
        node_impacts = self.node_head(h)

        # Graph-level predictions
        if batch is None:
            batch = torch.zeros(x.size(0), dtype=torch.long, device=x.device)
        graph_embedding = global_mean_pool(h, batch)
        graph_blast_radius = self.graph_head(graph_embedding)

        return node_impacts, graph_blast_radius

    def predict_blast_radius(self, data: Data) -> dict[str, Any]:
        """
        Predict blast radius for a single graph.

        Args:
            data: PyTorch Geometric Data object.

        Returns:
            Dictionary with node impacts and overall blast radius.
        """
        self.eval()
        with torch.no_grad():
            node_impacts, blast_radius = self.forward(
                data.x, data.edge_index, getattr(data, "batch", None)
            )

        return {
            "blast_radius_score": float(blast_radius.squeeze()),
            "node_impact_scores": node_impacts.squeeze().cpu().numpy().tolist()
            if node_impacts.dim() > 0
            else [float(node_impacts)],
            "num_nodes": data.x.size(0),
            "num_edges": data.edge_index.size(1) if data.edge_index.numel() > 0 else 0,
            "high_impact_nodes": int((node_impacts > 0.5).sum()),
        }

    def save(self, path: str | Path) -> None:
        """Save model weights."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        torch.save(self.state_dict(), path)
        logger.info("GNN model saved to %s", path)

    @classmethod
    def load(cls, path: str | Path, **kwargs: Any) -> BlastRadiusGNN:
        """Load model weights."""
        model = cls(**kwargs)
        state_dict = torch.load(str(path), map_location="cpu", weights_only=True)
        model.load_state_dict(state_dict)
        logger.info("GNN model loaded from %s", path)
        return model


class BlastRadiusTrainer:
    """
    Trainer for the Blast Radius GNN.

    Trains on synthetic or real dependency graphs with annotated
    blast radius labels.
    """

    def __init__(
        self,
        model: BlastRadiusGNN,
        learning_rate: float = 1e-3,
        weight_decay: float = 1e-5,
    ) -> None:
        self.model = model
        self.optimizer = torch.optim.Adam(
            model.parameters(),
            lr=learning_rate,
            weight_decay=weight_decay,
        )
        self.node_loss_fn = nn.BCELoss()
        self.graph_loss_fn = nn.MSELoss()

    def train_step(
        self, data: Data, node_labels: torch.Tensor, graph_label: torch.Tensor
    ) -> dict[str, float]:
        """
        Single training step.

        Args:
            data: PyG Data object.
            node_labels: Ground truth node impact labels [num_nodes, 1].
            graph_label: Ground truth blast radius [1].

        Returns:
            Loss dictionary.
        """
        self.model.train()
        self.optimizer.zero_grad()

        node_pred, graph_pred = self.model(
            data.x, data.edge_index, getattr(data, "batch", None)
        )

        node_loss = self.node_loss_fn(node_pred, node_labels)
        graph_loss = self.graph_loss_fn(graph_pred.squeeze(), graph_label)
        total_loss = node_loss + graph_loss

        total_loss.backward()
        torch.nn.utils.clip_grad_norm_(self.model.parameters(), max_norm=1.0)
        self.optimizer.step()

        return {
            "total_loss": float(total_loss),
            "node_loss": float(node_loss),
            "graph_loss": float(graph_loss),
        }

    def train_epoch(
        self, data_list: list[tuple[Data, torch.Tensor, torch.Tensor]]
    ) -> dict[str, float]:
        """Train for one epoch over a list of graphs."""
        epoch_losses = {"total_loss": 0.0, "node_loss": 0.0, "graph_loss": 0.0}

        for data, node_labels, graph_label in data_list:
            losses = self.train_step(data, node_labels, graph_label)
            for k, v in losses.items():
                epoch_losses[k] += v

        n = max(len(data_list), 1)
        return {k: v / n for k, v in epoch_losses.items()}
