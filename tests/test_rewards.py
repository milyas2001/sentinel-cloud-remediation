"""Tests for the reward function."""

from sentinel.agent.rewards import RewardCalculator, RewardSignal


def test_fix_reward():
    calc = RewardCalculator()
    signal = calc.calculate(
        action_success=True,
        finding_fixed=True,
        finding_severity="CRITICAL",
        healthcheck_passed=True,
        outage_detected=False,
        current_compliance_score=75.0,
        action_was_correct=True,
    )
    # Should get: fix_reward(1.0) + critical_bonus(2.0) + correct_action(0.2) + step_penalty(-0.1)
    assert signal.finding_fix == 1.0
    assert signal.severity_bonus == 2.0
    assert signal.action_correctness_bonus == 0.2
    assert signal.step_penalty == -0.1
    assert signal.total > 0


def test_outage_penalty():
    calc = RewardCalculator()
    signal = calc.calculate(
        action_success=True,
        finding_fixed=False,
        finding_severity="HIGH",
        healthcheck_passed=False,
        outage_detected=True,
        current_compliance_score=50.0,
        action_was_correct=False,
    )
    assert signal.outage_penalty == -100.0
    assert signal.total < -90


def test_healthcheck_failure():
    calc = RewardCalculator()
    signal = calc.calculate(
        action_success=True,
        finding_fixed=False,
        finding_severity="HIGH",
        healthcheck_passed=False,
        outage_detected=False,
        current_compliance_score=50.0,
        action_was_correct=False,
    )
    assert signal.healthcheck_penalty == -10.0


def test_noop_penalty():
    calc = RewardCalculator()
    signal = calc.calculate(
        action_success=True,
        finding_fixed=False,
        finding_severity=None,
        healthcheck_passed=True,
        outage_detected=False,
        current_compliance_score=50.0,
        action_was_correct=False,
        is_noop=True,
    )
    assert signal.total < 0


def test_episode_tracking():
    calc = RewardCalculator()
    for _ in range(5):
        calc.calculate(
            action_success=True,
            finding_fixed=True,
            finding_severity="HIGH",
            healthcheck_passed=True,
            outage_detected=False,
            current_compliance_score=80.0,
            action_was_correct=True,
        )
    assert calc.episode_steps == 5
    assert calc.total_episode_reward > 0
