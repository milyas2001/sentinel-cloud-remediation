"""
GNN Training Script for SENTINEL Blast Radius Prediction.

Trains the Graph Attention Network on synthetic dependency graphs.
Usage: python ml/train_gnn.py [--epochs 100] [--graphs 500]
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

import numpy as np
import torch
from torch_geometric.data import Data

# Ensure project is importable
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from rich.console import Console
from rich.progress import Progress, BarColumn, TextColumn, TimeRemainingColumn
from rich.table import Table

from sentinel.blast.gnn import BlastRadiusGNN, BlastRadiusTrainer
from sentinel.blast.graph import NODE_FEATURE_DIM

console = Console()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train SENTINEL Blast Radius GNN")
    parser.add_argument(
        "--epochs", type=int, default=100,
        help="Number of training epochs (default: 100)",
    )
    parser.add_argument(
        "--num-graphs", type=int, default=500,
        help="Number of synthetic training graphs (default: 500)",
    )
    parser.add_argument(
        "--learning-rate", type=float, default=1e-3,
        help="Learning rate (default: 1e-3)",
    )
    parser.add_argument(
        "--hidden-channels", type=int, default=64,
        help="Hidden channels in GAT layers (default: 64)",
    )
    parser.add_argument(
        "--num-heads", type=int, default=4,
        help="Number of attention heads (default: 4)",
    )
    parser.add_argument(
        "--checkpoint-dir", type=str, default="ml/checkpoints",
        help="Checkpoint directory",
    )
    parser.add_argument(
        "--seed", type=int, default=42,
        help="Random seed",
    )
    return parser.parse_args()


def generate_synthetic_graph(
    min_nodes: int = 5,
    max_nodes: int = 50,
    edge_probability: float = 0.15,
) -> tuple[Data, torch.Tensor, torch.Tensor]:
    """
    Generate a synthetic cloud resource dependency graph with labels.

    Returns:
        (data, node_labels, graph_label)
        - data: PyG Data object
        - node_labels: Per-node impact labels [num_nodes, 1]
        - graph_label: Graph-level blast radius [1]
    """
    num_nodes = random.randint(min_nodes, max_nodes)

    # Generate node features
    x = torch.zeros((num_nodes, NODE_FEATURE_DIM))
    for i in range(num_nodes):
        # Random service type
        service_idx = random.randint(0, 7)
        x[i, service_idx] = 1.0

        # Random resource type
        rtype_idx = random.randint(8, 14)
        x[i, rtype_idx] = 1.0

        # Criticality (20% chance)
        x[i, 15] = 1.0 if random.random() < 0.2 else 0.0

    # Generate edges (random DAG-like structure)
    edges_src: list[int] = []
    edges_dst: list[int] = []
    for i in range(num_nodes):
        for j in range(num_nodes):
            if i != j and random.random() < edge_probability:
                edges_src.append(i)
                edges_dst.append(j)

    if edges_src:
        edge_index = torch.tensor([edges_src, edges_dst], dtype=torch.long)
    else:
        # Ensure at least one edge
        edge_index = torch.tensor([[0], [min(1, num_nodes - 1)]], dtype=torch.long)

    # Generate labels based on graph structure
    # Nodes with more connections and critical flag have higher impact
    node_labels = torch.zeros((num_nodes, 1))
    for i in range(num_nodes):
        # Count connections
        in_degree = sum(1 for dst in edges_dst if dst == i)
        out_degree = sum(1 for src in edges_src if src == i)
        total_degree = in_degree + out_degree
        is_critical = float(x[i, 15])

        # Impact score based on connectivity and criticality
        impact = min(
            (total_degree / max(num_nodes * 0.3, 1)) * 0.6 +
            is_critical * 0.3 +
            random.random() * 0.1,
            1.0,
        )
        node_labels[i, 0] = impact

    # Graph-level blast radius based on average connectivity and critical nodes
    avg_degree = len(edges_src) / max(num_nodes, 1)
    critical_ratio = float(x[:, 15].sum()) / num_nodes
    graph_label = torch.tensor(
        min(avg_degree * 0.3 + critical_ratio * 0.5 + random.random() * 0.2, 1.0)
    )

    data = Data(x=x, edge_index=edge_index)
    return data, node_labels, graph_label


def main() -> None:
    args = parse_args()

    # Set seeds
    random.seed(args.seed)
    np.random.seed(args.seed)
    torch.manual_seed(args.seed)

    console.print("[bold cyan]SENTINEL GNN Training -- Blast Radius Prediction[/]\n")
    console.print(f"Epochs:          {args.epochs}")
    console.print(f"Training graphs: {args.num_graphs}")
    console.print(f"Learning rate:   {args.learning_rate}")
    console.print(f"Hidden channels: {args.hidden_channels}")
    console.print(f"Attention heads: {args.num_heads}")
    console.print()

    # Generate training data
    console.print("[bold]Generating synthetic training graphs...[/]")
    train_data: list[tuple[Data, torch.Tensor, torch.Tensor]] = []
    val_data: list[tuple[Data, torch.Tensor, torch.Tensor]] = []

    for i in range(args.num_graphs):
        graph = generate_synthetic_graph()
        if i < int(args.num_graphs * 0.8):
            train_data.append(graph)
        else:
            val_data.append(graph)

    console.print(f"  Train: {len(train_data)} graphs, Val: {len(val_data)} graphs\n")

    # Create model and trainer
    model = BlastRadiusGNN(
        in_channels=NODE_FEATURE_DIM,
        hidden_channels=args.hidden_channels,
        num_heads=args.num_heads,
    )

    total_params = sum(p.numel() for p in model.parameters())
    trainable_params = sum(p.numel() for p in model.parameters() if p.requires_grad)
    console.print(f"Model parameters: {total_params:,} total, {trainable_params:,} trainable\n")

    trainer = BlastRadiusTrainer(
        model=model,
        learning_rate=args.learning_rate,
    )

    # Training loop
    best_val_loss = float("inf")
    history: list[dict[str, float]] = []
    checkpoint_dir = Path(args.checkpoint_dir)
    checkpoint_dir.mkdir(parents=True, exist_ok=True)

    with Progress(
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TimeRemainingColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Training GNN...", total=args.epochs)

        for epoch in range(args.epochs):
            # Shuffle training data
            random.shuffle(train_data)

            # Train
            train_losses = trainer.train_epoch(train_data)

            # Validate
            model.eval()
            val_losses = {"total_loss": 0.0, "node_loss": 0.0, "graph_loss": 0.0}
            with torch.no_grad():
                for data, node_labels, graph_label in val_data:
                    node_pred, graph_pred = model(data.x, data.edge_index)
                    n_loss = torch.nn.functional.binary_cross_entropy(node_pred, node_labels)
                    g_loss = torch.nn.functional.mse_loss(graph_pred.squeeze(), graph_label)
                    val_losses["total_loss"] += float(n_loss + g_loss)
                    val_losses["node_loss"] += float(n_loss)
                    val_losses["graph_loss"] += float(g_loss)

            n_val = max(len(val_data), 1)
            val_losses = {k: v / n_val for k, v in val_losses.items()}

            epoch_record = {
                "epoch": epoch + 1,
                "train_loss": train_losses["total_loss"],
                "val_loss": val_losses["total_loss"],
                "train_node_loss": train_losses["node_loss"],
                "train_graph_loss": train_losses["graph_loss"],
                "val_node_loss": val_losses["node_loss"],
                "val_graph_loss": val_losses["graph_loss"],
            }
            history.append(epoch_record)

            # Save best model
            if val_losses["total_loss"] < best_val_loss:
                best_val_loss = val_losses["total_loss"]
                model.save(checkpoint_dir / "blast_radius_gnn_best.pt")

            progress.update(
                task,
                advance=1,
                description=f"Epoch {epoch+1}/{args.epochs} | "
                            f"Train: {train_losses['total_loss']:.4f} | "
                            f"Val: {val_losses['total_loss']:.4f}",
            )

    # Save final model
    model.save(checkpoint_dir / "blast_radius_gnn_final.pt")

    # Save training history
    history_path = checkpoint_dir / "gnn_training_history.json"
    with open(history_path, "w") as f:
        json.dump(history, f, indent=2)

    # Print summary
    table = Table(title="GNN Training Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", justify="right", style="green")

    table.add_row("Total Epochs", str(args.epochs))
    table.add_row("Best Val Loss", f"{best_val_loss:.4f}")
    table.add_row("Final Train Loss", f"{history[-1]['train_loss']:.4f}")
    table.add_row("Final Val Loss", f"{history[-1]['val_loss']:.4f}")
    table.add_row("Model Params", f"{total_params:,}")
    table.add_row("Model Path", str(checkpoint_dir / "blast_radius_gnn_best.pt"))

    console.print(table)
    console.print(f"\n[bold green]Training complete! History saved to {history_path}[/]")


if __name__ == "__main__":
    main()
