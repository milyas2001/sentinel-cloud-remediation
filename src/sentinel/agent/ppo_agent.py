"""
PPO Agent using Stable Baselines3 for cloud security remediation.

Wraps SB3's PPO implementation with SENTINEL-specific configuration,
custom network architecture, and model persistence.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import numpy as np
import torch
from stable_baselines3 import PPO
from stable_baselines3.common.callbacks import (
    BaseCallback,
    CheckpointCallback,
    EvalCallback,
)
from stable_baselines3.common.policies import ActorCriticPolicy
from stable_baselines3.common.torch_layers import BaseFeaturesExtractor
import gymnasium as gym

from sentinel.agent.state import OBS_SIZE

logger = logging.getLogger(__name__)


class SentinelFeatureExtractor(BaseFeaturesExtractor):
    """
    Custom feature extractor for the cloud security observation space.

    Architecture:
    - Linear layer to reduce finding features
    - Two hidden layers with ReLU
    - Batch normalization for stability
    """

    def __init__(
        self,
        observation_space: gym.spaces.Box,
        features_dim: int = 256,
    ) -> None:
        super().__init__(observation_space, features_dim)

        obs_size = int(np.prod(observation_space.shape))

        self.net = torch.nn.Sequential(
            torch.nn.Linear(obs_size, 512),
            torch.nn.LayerNorm(512),
            torch.nn.ReLU(),
            torch.nn.Dropout(0.1),
            torch.nn.Linear(512, 256),
            torch.nn.LayerNorm(256),
            torch.nn.ReLU(),
            torch.nn.Dropout(0.1),
            torch.nn.Linear(256, features_dim),
            torch.nn.ReLU(),
        )

    def forward(self, observations: torch.Tensor) -> torch.Tensor:
        return self.net(observations)


class RewardLoggingCallback(BaseCallback):
    """Callback that logs reward statistics during training."""

    def __init__(self, log_interval: int = 100, verbose: int = 1) -> None:
        super().__init__(verbose)
        self.log_interval = log_interval
        self.episode_rewards: list[float] = []
        self.episode_lengths: list[int] = []
        self._current_reward = 0.0
        self._current_length = 0

    def _on_step(self) -> bool:
        # Accumulate rewards
        rewards = self.locals.get("rewards", [])
        dones = self.locals.get("dones", [])

        if len(rewards) > 0:
            self._current_reward += float(rewards[0])
            self._current_length += 1

        if len(dones) > 0 and dones[0]:
            self.episode_rewards.append(self._current_reward)
            self.episode_lengths.append(self._current_length)
            self._current_reward = 0.0
            self._current_length = 0

        if self.num_timesteps % self.log_interval == 0 and self.episode_rewards:
            recent = self.episode_rewards[-10:]
            avg_reward = np.mean(recent)
            avg_length = np.mean(self.episode_lengths[-10:])
            if self.verbose >= 1:
                logger.info(
                    "Training step %d: avg_reward=%.2f, avg_length=%.1f, episodes=%d",
                    self.num_timesteps, avg_reward, avg_length,
                    len(self.episode_rewards),
                )
        return True

    def get_metrics(self) -> dict[str, Any]:
        """Return training metrics."""
        if not self.episode_rewards:
            return {}
        return {
            "total_episodes": len(self.episode_rewards),
            "avg_reward": float(np.mean(self.episode_rewards)),
            "max_reward": float(np.max(self.episode_rewards)),
            "min_reward": float(np.min(self.episode_rewards)),
            "recent_avg_reward": float(np.mean(self.episode_rewards[-10:])),
            "avg_episode_length": float(np.mean(self.episode_lengths)),
        }


class SentinelPPOAgent:
    """
    SENTINEL PPO Agent for autonomous cloud security remediation.

    Wraps Stable Baselines3 PPO with:
    - Custom feature extractor for cloud state observations
    - Tuned hyperparameters for security remediation
    - Model saving/loading
    - Training metrics tracking
    """

    def __init__(
        self,
        env: gym.Env,
        learning_rate: float = 3e-4,
        n_steps: int = 2048,
        batch_size: int = 64,
        n_epochs: int = 10,
        gamma: float = 0.99,
        gae_lambda: float = 0.95,
        clip_range: float = 0.2,
        ent_coef: float = 0.01,
        vf_coef: float = 0.5,
        max_grad_norm: float = 0.5,
        device: str = "auto",
        verbose: int = 1,
    ) -> None:
        self.env = env
        self.verbose = verbose

        # Custom policy kwargs with our feature extractor
        policy_kwargs = {
            "features_extractor_class": SentinelFeatureExtractor,
            "features_extractor_kwargs": {"features_dim": 256},
            "net_arch": {
                "pi": [128, 64],  # Policy network
                "vf": [128, 64],  # Value network
            },
            "activation_fn": torch.nn.ReLU,
        }

        self.model = PPO(
            policy="MlpPolicy",
            env=env,
            learning_rate=learning_rate,
            n_steps=n_steps,
            batch_size=batch_size,
            n_epochs=n_epochs,
            gamma=gamma,
            gae_lambda=gae_lambda,
            clip_range=clip_range,
            ent_coef=ent_coef,
            vf_coef=vf_coef,
            max_grad_norm=max_grad_norm,
            policy_kwargs=policy_kwargs,
            device=device,
            verbose=verbose,
        )

        self._reward_callback = RewardLoggingCallback(verbose=verbose)

    def train(
        self,
        total_timesteps: int = 50_000,
        checkpoint_dir: Path | None = None,
        eval_env: gym.Env | None = None,
    ) -> dict[str, Any]:
        """
        Train the PPO agent.

        Args:
            total_timesteps: Total number of training timesteps.
            checkpoint_dir: Directory for saving checkpoints.
            eval_env: Optional evaluation environment.

        Returns:
            Training metrics dictionary.
        """
        callbacks = [self._reward_callback]

        if checkpoint_dir:
            checkpoint_dir.mkdir(parents=True, exist_ok=True)
            checkpoint_cb = CheckpointCallback(
                save_freq=5000,
                save_path=str(checkpoint_dir),
                name_prefix="sentinel_ppo",
            )
            callbacks.append(checkpoint_cb)

        if eval_env:
            eval_cb = EvalCallback(
                eval_env,
                best_model_save_path=str(checkpoint_dir) if checkpoint_dir else None,
                log_path=str(checkpoint_dir) if checkpoint_dir else None,
                eval_freq=2000,
                n_eval_episodes=5,
                deterministic=True,
            )
            callbacks.append(eval_cb)

        logger.info("Starting PPO training for %d timesteps", total_timesteps)
        self.model.learn(
            total_timesteps=total_timesteps,
            callback=callbacks,
            progress_bar=True,
        )

        return self._reward_callback.get_metrics()

    def predict(
        self,
        observation: np.ndarray,
        deterministic: bool = True,
    ) -> tuple[int, dict[str, Any] | None]:
        """
        Predict the best action given an observation.

        Args:
            observation: Current state observation.
            deterministic: Whether to use deterministic policy.

        Returns:
            (action, state) tuple.
        """
        action, state = self.model.predict(observation, deterministic=deterministic)
        return int(action), state

    def save(self, path: str | Path) -> None:
        """Save the trained model."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.model.save(str(path))
        logger.info("Model saved to %s", path)

    @classmethod
    def load(
        cls,
        path: str | Path,
        env: gym.Env | None = None,
        device: str = "auto",
    ) -> SentinelPPOAgent:
        """Load a trained model."""
        agent = cls.__new__(cls)
        agent.model = PPO.load(str(path), env=env, device=device)
        agent.env = env
        agent.verbose = 1
        agent._reward_callback = RewardLoggingCallback()
        logger.info("Model loaded from %s", path)
        return agent

    def get_training_metrics(self) -> dict[str, Any]:
        """Get current training metrics."""
        return self._reward_callback.get_metrics()
