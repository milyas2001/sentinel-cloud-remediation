"""
Reward function for the Cloud Security RL environment.

Reward structure:
  +1.0  per finding successfully fixed
  +2.0  for fixing CRITICAL findings
  +0.5  compliance score improvement bonus
  -0.1  per step (encourage efficiency)
  -10   per healthcheck failure (service degradation)
  -100  per outage (critical service down)
  -5    for invalid/failed action
  +0.2  for choosing correct action type for a finding
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class RewardSignal:
    """Breakdown of reward components for a single step."""
    finding_fix: float = 0.0
    severity_bonus: float = 0.0
    compliance_bonus: float = 0.0
    step_penalty: float = 0.0
    healthcheck_penalty: float = 0.0
    outage_penalty: float = 0.0
    invalid_action_penalty: float = 0.0
    action_correctness_bonus: float = 0.0

    @property
    def total(self) -> float:
        return (
            self.finding_fix
            + self.severity_bonus
            + self.compliance_bonus
            + self.step_penalty
            + self.healthcheck_penalty
            + self.outage_penalty
            + self.invalid_action_penalty
            + self.action_correctness_bonus
        )

    def to_dict(self) -> dict[str, float]:
        return {
            "finding_fix": self.finding_fix,
            "severity_bonus": self.severity_bonus,
            "compliance_bonus": self.compliance_bonus,
            "step_penalty": self.step_penalty,
            "healthcheck_penalty": self.healthcheck_penalty,
            "outage_penalty": self.outage_penalty,
            "invalid_action_penalty": self.invalid_action_penalty,
            "action_correctness_bonus": self.action_correctness_bonus,
            "total": self.total,
        }


class RewardCalculator:
    """
    Computes reward signals for the RL agent.

    The reward function is designed to:
    1. Strongly incentivize fixing critical findings
    2. Penalize service degradation or outages
    3. Encourage efficient remediation (fewer steps)
    4. Reward choosing the correct remediation action
    """

    # Reward constants
    FIX_REWARD = 1.0
    CRITICAL_FIX_BONUS = 2.0
    HIGH_FIX_BONUS = 1.0
    COMPLIANCE_IMPROVEMENT_BONUS = 0.5
    STEP_PENALTY = -0.1
    HEALTHCHECK_FAILURE_PENALTY = -10.0
    OUTAGE_PENALTY = -100.0
    INVALID_ACTION_PENALTY = -5.0
    CORRECT_ACTION_BONUS = 0.2
    NOOP_PENALTY = -0.5

    def __init__(self) -> None:
        self._previous_compliance_score: float = 0.0
        self._total_reward: float = 0.0
        self._episode_steps: int = 0

    def reset(self) -> None:
        """Reset reward calculator for a new episode."""
        self._previous_compliance_score = 0.0
        self._total_reward = 0.0
        self._episode_steps = 0

    def calculate(
        self,
        action_success: bool,
        finding_fixed: bool,
        finding_severity: str | None,
        healthcheck_passed: bool,
        outage_detected: bool,
        current_compliance_score: float,
        action_was_correct: bool,
        is_noop: bool = False,
    ) -> RewardSignal:
        """
        Calculate reward for a single step.

        Args:
            action_success: Whether the action executed successfully.
            finding_fixed: Whether the action fixed the finding.
            finding_severity: Severity of the finding ("CRITICAL", "HIGH", etc.).
            healthcheck_passed: Whether post-action healthcheck passed.
            outage_detected: Whether an outage was detected.
            current_compliance_score: Current overall compliance score (0-100).
            action_was_correct: Whether the chosen action was appropriate.
            is_noop: Whether the action was a no-op.

        Returns:
            RewardSignal with detailed breakdown.
        """
        self._episode_steps += 1
        signal = RewardSignal()

        # Step penalty (encourage efficiency)
        signal.step_penalty = self.STEP_PENALTY

        # NOOP penalty
        if is_noop:
            signal.invalid_action_penalty = self.NOOP_PENALTY
            self._total_reward += signal.total
            return signal

        # Outage penalty (most severe)
        if outage_detected:
            signal.outage_penalty = self.OUTAGE_PENALTY
            self._total_reward += signal.total
            return signal

        # Healthcheck failure penalty
        if not healthcheck_passed:
            signal.healthcheck_penalty = self.HEALTHCHECK_FAILURE_PENALTY
            self._total_reward += signal.total
            return signal

        # Failed action penalty
        if not action_success:
            signal.invalid_action_penalty = self.INVALID_ACTION_PENALTY
            self._total_reward += signal.total
            return signal

        # Finding fixed reward
        if finding_fixed:
            signal.finding_fix = self.FIX_REWARD

            # Severity bonus
            if finding_severity == "CRITICAL":
                signal.severity_bonus = self.CRITICAL_FIX_BONUS
            elif finding_severity == "HIGH":
                signal.severity_bonus = self.HIGH_FIX_BONUS

        # Action correctness bonus
        if action_was_correct:
            signal.action_correctness_bonus = self.CORRECT_ACTION_BONUS

        # Compliance improvement bonus
        if current_compliance_score > self._previous_compliance_score:
            improvement = current_compliance_score - self._previous_compliance_score
            signal.compliance_bonus = self.COMPLIANCE_IMPROVEMENT_BONUS * (improvement / 10.0)

        self._previous_compliance_score = current_compliance_score
        self._total_reward += signal.total

        return signal

    @property
    def total_episode_reward(self) -> float:
        return self._total_reward

    @property
    def episode_steps(self) -> int:
        return self._episode_steps
