"""Tests for the GNN blast radius model."""

import torch
from torch_geometric.data import Data

from sentinel.blast.gnn import BlastRadiusGNN
from sentinel.blast.graph import NODE_FEATURE_DIM


def test_gnn_forward():
    model = BlastRadiusGNN(in_channels=NODE_FEATURE_DIM)
    model.eval()

    # Create small test graph
    num_nodes = 10
    x = torch.randn(num_nodes, NODE_FEATURE_DIM)
    edge_index = torch.tensor(
        [[0, 1, 2, 3, 4, 0, 1], [1, 2, 3, 4, 5, 3, 4]], dtype=torch.long
    )

    with torch.no_grad():
        node_impacts, graph_blast = model(x, edge_index)

    assert node_impacts.shape == (num_nodes, 1)
    assert graph_blast.shape == (1, 1)
    # Sigmoid output should be in [0, 1]
    assert torch.all(node_impacts >= 0) and torch.all(node_impacts <= 1)
    assert 0 <= float(graph_blast) <= 1


def test_gnn_predict():
    model = BlastRadiusGNN(in_channels=NODE_FEATURE_DIM)

    data = Data(
        x=torch.randn(5, NODE_FEATURE_DIM),
        edge_index=torch.tensor([[0, 1, 2], [1, 2, 3]], dtype=torch.long),
    )
    result = model.predict_blast_radius(data)
    assert "blast_radius_score" in result
    assert "node_impact_scores" in result
    assert 0 <= result["blast_radius_score"] <= 1


def test_gnn_empty_graph():
    model = BlastRadiusGNN(in_channels=NODE_FEATURE_DIM)

    data = Data(
        x=torch.randn(1, NODE_FEATURE_DIM),
        edge_index=torch.zeros((2, 0), dtype=torch.long),
    )
    result = model.predict_blast_radius(data)
    assert "blast_radius_score" in result
