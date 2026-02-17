"""Tests for the Gymnasium environment."""

import numpy as np

from sentinel.agent.environment import CloudSecurityEnv
from sentinel.agent.state import OBS_SIZE
from sentinel.agent.actions import NUM_ACTIONS, ActionType, MAX_FINDINGS


MAX_FINDINGS_LOCAL = 50  # From state module


def test_env_creation():
    env = CloudSecurityEnv()
    assert env.observation_space.shape == (OBS_SIZE,)
    assert env.action_space.n == MAX_FINDINGS_LOCAL * NUM_ACTIONS


def test_env_reset():
    env = CloudSecurityEnv()
    obs, info = env.reset()
    assert obs.shape == (OBS_SIZE,)
    assert "num_findings" in info


def test_env_step():
    env = CloudSecurityEnv()
    obs, info = env.reset()

    # Take a NOOP action
    action = 0 * NUM_ACTIONS + ActionType.NOOP
    obs, reward, terminated, truncated, step_info = env.step(action)
    assert obs.shape == (OBS_SIZE,)
    assert isinstance(reward, float)
    assert isinstance(terminated, bool)
    assert isinstance(truncated, bool)


def test_env_step_skip():
    env = CloudSecurityEnv()
    obs, _ = env.reset()

    # Skip first finding
    action = 0 * NUM_ACTIONS + ActionType.SKIP_FINDING
    obs, reward, terminated, truncated, info = env.step(action)
    assert "action_type" in info


def test_env_max_steps():
    env = CloudSecurityEnv(max_steps=5)
    obs, _ = env.reset()

    for _ in range(10):
        action = 0 * NUM_ACTIONS + ActionType.NOOP
        obs, reward, terminated, truncated, info = env.step(action)
        if truncated:
            break

    assert truncated
