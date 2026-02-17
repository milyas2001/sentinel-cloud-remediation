"""
Training loop for the SENTINEL PPO agent.

Orchestrates environment creation, training, evaluation, and model persistence.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

import numpy as np
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn

from sentinel.agent.environment import CloudSecurityEnv
from sentinel.agent.ppo_agent import SentinelPPOAgent

logger = logging.getLogger(__name__)
console = Console()


class Trainer:
    """
    Training orchestrator for SENTINEL PPO agent.

    Handles:
    - Environment creation and configuration
    - Training loop with logging
    - Periodic evaluation
    - Model checkpointing
    - Metrics tracking and export
    """

    def __init__(
        self,
        total_timesteps: int = 50_000,
        checkpoint_dir: Path = Path("ml/checkpoints"),
        endpoint_url: str = "http://localhost:4566",
        region: str = "us-east-1",
        learning_rate: float = 3e-4,
        n_steps: int = 2048,
        batch_size: int = 64,
        gamma: float = 0.99,
        max_episode_steps: int = 100,
    ) -> None:
        self.total_timesteps = total_timesteps
        self.checkpoint_dir = checkpoint_dir
        self.endpoint_url = endpoint_url
        self.region = region
        self.learning_rate = learning_rate
        self.n_steps = n_steps
        self.batch_size = batch_size
        self.gamma = gamma
        self.max_episode_steps = max_episode_steps

        self.checkpoint_dir.mkdir(parents=True, exist_ok=True)
        self._metrics_history: list[dict[str, Any]] = []

    def train(self) -> dict[str, Any]:
        """
        Run the full training pipeline.

        Returns:
            Final training metrics.
        """
        console.print("[bold green]Initializing training environment...[/]")

        # Create training environment
        train_env = CloudSecurityEnv(
            endpoint_url=self.endpoint_url,
            region=self.region,
            max_steps=self.max_episode_steps,
        )

        # Create evaluation environment
        eval_env = CloudSecurityEnv(
            endpoint_url=self.endpoint_url,
            region=self.region,
            max_steps=self.max_episode_steps,
        )

        console.print("[bold green]Creating PPO agent...[/]")

        agent = SentinelPPOAgent(
            env=train_env,
            learning_rate=self.learning_rate,
            n_steps=self.n_steps,
            batch_size=self.batch_size,
            gamma=self.gamma,
        )

        console.print(
            f"[bold green]Training for {self.total_timesteps:,} timesteps...[/]"
        )

        # Train
        metrics = agent.train(
            total_timesteps=self.total_timesteps,
            checkpoint_dir=self.checkpoint_dir,
            eval_env=eval_env,
        )

        # Save final model
        final_path = self.checkpoint_dir / "ppo_sentinel"
        agent.save(final_path)

        # Run final evaluation
        console.print("[bold green]Running final evaluation...[/]")
        eval_metrics = self._evaluate(agent, eval_env, n_episodes=10)
        metrics["evaluation"] = eval_metrics

        # Save metrics
        self._save_metrics(metrics)

        console.print("[bold green]Training complete![/]")
        self._print_summary(metrics)

        return metrics

    def _evaluate(
        self,
        agent: SentinelPPOAgent,
        env: CloudSecurityEnv,
        n_episodes: int = 10,
    ) -> dict[str, Any]:
        """Run evaluation episodes and collect metrics."""
        episode_rewards: list[float] = []
        episode_lengths: list[int] = []
        findings_fixed: list[int] = []

        for ep in range(n_episodes):
            obs, info = env.reset()
            total_reward = 0.0
            steps = 0
            fixed = 0
            initial_findings = info.get("num_findings", 0)

            while True:
                action, _ = agent.predict(obs, deterministic=True)
                obs, reward, terminated, truncated, info = env.step(action)
                total_reward += reward
                steps += 1

                if info.get("finding_fixed", False):
                    fixed += 1

                if terminated or truncated:
                    break

            episode_rewards.append(total_reward)
            episode_lengths.append(steps)
            findings_fixed.append(fixed)

        return {
            "avg_reward": float(np.mean(episode_rewards)),
            "std_reward": float(np.std(episode_rewards)),
            "avg_length": float(np.mean(episode_lengths)),
            "avg_findings_fixed": float(np.mean(findings_fixed)),
            "max_reward": float(np.max(episode_rewards)),
            "min_reward": float(np.min(episode_rewards)),
        }

    def _save_metrics(self, metrics: dict[str, Any]) -> None:
        """Save training metrics to file."""
        metrics_path = self.checkpoint_dir / "training_metrics.json"
        metrics["timestamp"] = datetime.utcnow().isoformat()
        metrics["config"] = {
            "total_timesteps": self.total_timesteps,
            "learning_rate": self.learning_rate,
            "n_steps": self.n_steps,
            "batch_size": self.batch_size,
            "gamma": self.gamma,
        }
        with open(metrics_path, "w") as f:
            json.dump(metrics, f, indent=2, default=str)
        logger.info("Metrics saved to %s", metrics_path)

    def _print_summary(self, metrics: dict[str, Any]) -> None:
        """Print training summary."""
        from rich.table import Table

        table = Table(title="Training Summary")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", justify="right", style="green")

        table.add_row("Total Episodes", str(metrics.get("total_episodes", "N/A")))
        table.add_row("Avg Reward", f"{metrics.get('avg_reward', 0):.2f}")
        table.add_row("Max Reward", f"{metrics.get('max_reward', 0):.2f}")
        table.add_row("Avg Episode Length", f"{metrics.get('avg_episode_length', 0):.1f}")

        if "evaluation" in metrics:
            ev = metrics["evaluation"]
            table.add_row("Eval Avg Reward", f"{ev.get('avg_reward', 0):.2f}")
            table.add_row("Eval Avg Findings Fixed", f"{ev.get('avg_findings_fixed', 0):.1f}")

        console.print(table)
