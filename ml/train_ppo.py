"""
PPO Training Script for SENTINEL.

Trains the PPO agent on the cloud security environment.
Usage: python ml/train_ppo.py [--timesteps 50000] [--endpoint http://localhost:4566]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Ensure project is importable
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from rich.console import Console
from rich.panel import Panel

from sentinel.agent.environment import CloudSecurityEnv
from sentinel.agent.ppo_agent import SentinelPPOAgent
from sentinel.agent.trainer import Trainer

console = Console()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train SENTINEL PPO Agent")
    parser.add_argument(
        "--timesteps", type=int, default=50_000,
        help="Total training timesteps (default: 50000)",
    )
    parser.add_argument(
        "--learning-rate", type=float, default=3e-4,
        help="Learning rate (default: 3e-4)",
    )
    parser.add_argument(
        "--batch-size", type=int, default=64,
        help="Batch size (default: 64)",
    )
    parser.add_argument(
        "--gamma", type=float, default=0.99,
        help="Discount factor (default: 0.99)",
    )
    parser.add_argument(
        "--n-steps", type=int, default=2048,
        help="Steps per rollout (default: 2048)",
    )
    parser.add_argument(
        "--endpoint", type=str, default="http://localhost:4566",
        help="LocalStack endpoint URL",
    )
    parser.add_argument(
        "--checkpoint-dir", type=str, default="ml/checkpoints",
        help="Checkpoint directory",
    )
    parser.add_argument(
        "--max-episode-steps", type=int, default=100,
        help="Maximum steps per episode",
    )
    parser.add_argument(
        "--eval-episodes", type=int, default=10,
        help="Number of evaluation episodes",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    console.print(Panel(
        "[bold cyan]SENTINEL PPO Training[/]\n\n"
        f"Timesteps:     {args.timesteps:,}\n"
        f"Learning Rate: {args.learning_rate}\n"
        f"Batch Size:    {args.batch_size}\n"
        f"Gamma:         {args.gamma}\n"
        f"N-Steps:       {args.n_steps}\n"
        f"Endpoint:      {args.endpoint}\n"
        f"Checkpoint:    {args.checkpoint_dir}",
        title="Configuration",
        expand=False,
    ))

    trainer = Trainer(
        total_timesteps=args.timesteps,
        checkpoint_dir=Path(args.checkpoint_dir),
        endpoint_url=args.endpoint,
        learning_rate=args.learning_rate,
        batch_size=args.batch_size,
        gamma=args.gamma,
        max_episode_steps=args.max_episode_steps,
    )

    metrics = trainer.train()

    # Save final metrics
    metrics_path = Path(args.checkpoint_dir) / "final_metrics.json"
    with open(metrics_path, "w") as f:
        json.dump(metrics, f, indent=2, default=str)

    console.print(f"\n[bold green]Training complete! Metrics saved to {metrics_path}[/]")


if __name__ == "__main__":
    main()
