"""
Custom Gymnasium environment for Cloud Security Posture Remediation.

State:  Resource configurations + dependency graph features
Action: Remediation actions (modify SG, enable encryption, restrict IAM, etc.)
Reward: +1 fix, -10 healthcheck failure, -100 outage
"""

from __future__ import annotations

import logging
from typing import Any

import gymnasium as gym
import numpy as np
from gymnasium import spaces

from sentinel.agent.actions import (
    NUM_ACTIONS,
    ActionExecutor,
    ActionType,
    get_action_for_finding,
    ACTION_DESCRIPTIONS,
)
from sentinel.agent.rewards import RewardCalculator
from sentinel.agent.state import (
    MAX_FINDINGS,
    OBS_SIZE,
    CloudState,
)
from sentinel.scanner.findings import Finding

logger = logging.getLogger(__name__)


class CloudSecurityEnv(gym.Env):
    """
    Gymnasium environment for cloud security remediation via RL.

    Observation space: Flat vector encoding active findings, resource features,
                       and compliance posture.
    Action space: Discrete -- select (finding_index, action_type).
                  Encoded as a single integer: finding_index * NUM_ACTIONS + action_type.
    """

    metadata = {"render_modes": ["human", "ansi"]}

    def __init__(
        self,
        endpoint_url: str | None = None,
        region: str = "us-east-1",
        max_steps: int = 100,
        render_mode: str | None = None,
        findings: list[Finding] | None = None,
        session: Any = None,
    ) -> None:
        super().__init__()

        self.endpoint_url = endpoint_url
        self.region = region
        self.max_steps = max_steps
        self.render_mode = render_mode

        # Action: select which finding to act on and what action to take
        # Encoded as: finding_idx * NUM_ACTIONS + action_type
        self.action_space = spaces.Discrete(MAX_FINDINGS * NUM_ACTIONS)

        # Observation: flat state vector
        self.observation_space = spaces.Box(
            low=0.0,
            high=1.0,
            shape=(OBS_SIZE,),
            dtype=np.float32,
        )

        # Internal state
        self._findings: list[Finding] = findings or []
        self._active_mask: np.ndarray = np.zeros(MAX_FINDINGS, dtype=bool)
        self._state = CloudState()
        self._reward_calc = RewardCalculator()
        self._step_count = 0
        self._session = session
        self._action_executor: ActionExecutor | None = None
        self._remediation_history: list[dict[str, Any]] = []

        # Deferred initialization of AWS clients
        self._initialized = False

    def _lazy_init(self) -> None:
        """Initialize AWS clients lazily."""
        if self._initialized:
            return
        if self._session is None:
            import boto3
            kwargs: dict[str, Any] = {"region_name": self.region}
            self._session = boto3.Session(**kwargs)
            if self.endpoint_url:
                original_client = self._session.client
                def patched_client(service_name: str, **kw: Any) -> Any:
                    kw.setdefault("endpoint_url", self.endpoint_url)
                    kw.setdefault("region_name", self.region)
                    return original_client(service_name, **kw)
                self._session.client = patched_client  # type: ignore[assignment]

        self._action_executor = ActionExecutor(self._session, self.region)
        self._initialized = True

    def reset(
        self,
        *,
        seed: int | None = None,
        options: dict[str, Any] | None = None,
    ) -> tuple[np.ndarray, dict[str, Any]]:
        """
        Reset environment for a new episode.

        If no findings were injected, runs a fresh scan.
        """
        super().reset(seed=seed)
        self._lazy_init()

        self._step_count = 0
        self._reward_calc.reset()
        self._remediation_history = []

        # Get findings from scan or use injected ones
        if not self._findings:
            self._findings = self._scan_environment()

        # Cap at MAX_FINDINGS
        active = self._findings[:MAX_FINDINGS]
        self._active_mask = np.zeros(MAX_FINDINGS, dtype=bool)
        self._active_mask[:len(active)] = True

        # Build state
        self._state = CloudState()
        self._state.num_active_findings = len(active)
        for i, finding in enumerate(active):
            self._state.finding_features[i] = CloudState.encode_finding(finding)

        # Compute initial compliance
        self._state.compliance_scores = self._compute_compliance()

        obs = self._state.to_observation()
        info = {
            "num_findings": len(active),
            "compliance_scores": self._state.compliance_scores,
        }

        return obs, info

    def step(
        self, action: int | np.integer,
    ) -> tuple[np.ndarray, float, bool, bool, dict[str, Any]]:
        """
        Execute one remediation step.

        Args:
            action: Encoded as finding_index * NUM_ACTIONS + action_type.

        Returns:
            (observation, reward, terminated, truncated, info)
        """
        self._step_count += 1
        action_int = int(action)

        # Decode action
        finding_idx = action_int // NUM_ACTIONS
        action_type_int = action_int % NUM_ACTIONS
        action_type = ActionType(action_type_int)

        info: dict[str, Any] = {
            "step": self._step_count,
            "finding_index": finding_idx,
            "action_type": action_type.name,
            "action_name": ACTION_DESCRIPTIONS.get(action_type, "Unknown"),
        }

        # Check if finding index is valid and active
        if finding_idx >= MAX_FINDINGS or not self._active_mask[finding_idx]:
            # Invalid action -- target a non-existent or already-fixed finding
            reward_signal = self._reward_calc.calculate(
                action_success=False,
                finding_fixed=False,
                finding_severity=None,
                healthcheck_passed=True,
                outage_detected=False,
                current_compliance_score=self._state.compliance_scores.get("cis", 0.0),
                action_was_correct=False,
                is_noop=(action_type == ActionType.NOOP),
            )
            obs = self._state.to_observation()
            terminated = self._check_terminated()
            truncated = self._step_count >= self.max_steps
            info["reward_breakdown"] = reward_signal.to_dict()
            return obs, reward_signal.total, terminated, truncated, info

        finding = self._findings[finding_idx]

        # Determine if action is correct for this finding
        expected_action = get_action_for_finding(finding)
        action_was_correct = (action_type == expected_action)

        # Execute the action
        if self._action_executor and action_type not in (ActionType.NOOP, ActionType.SKIP_FINDING):
            result = self._action_executor.execute(action_type, finding, finding_idx)
            action_success = result.success
        elif action_type == ActionType.SKIP_FINDING:
            action_success = True
        else:
            action_success = action_type == ActionType.NOOP

        # Run healthcheck
        healthcheck_passed, outage_detected = self._run_healthcheck()

        # Determine if finding was fixed
        finding_fixed = action_success and action_was_correct and action_type != ActionType.SKIP_FINDING

        if finding_fixed:
            self._active_mask[finding_idx] = False
            self._state.num_active_findings = int(self._active_mask.sum())
            self._state.finding_features[finding_idx] = np.zeros_like(
                self._state.finding_features[finding_idx]
            )

        # Update compliance scores
        self._state.compliance_scores = self._compute_compliance()
        self._state.steps_taken = self._step_count

        # Calculate reward
        reward_signal = self._reward_calc.calculate(
            action_success=action_success,
            finding_fixed=finding_fixed,
            finding_severity=finding.severity if finding_fixed else None,
            healthcheck_passed=healthcheck_passed,
            outage_detected=outage_detected,
            current_compliance_score=self._state.compliance_scores.get("cis", 0.0),
            action_was_correct=action_was_correct,
            is_noop=(action_type == ActionType.NOOP),
        )

        # Log remediation
        self._remediation_history.append({
            "step": self._step_count,
            "finding_rule": finding.rule_id,
            "action": action_type.name,
            "success": action_success,
            "fixed": finding_fixed,
            "reward": reward_signal.total,
        })

        obs = self._state.to_observation()
        terminated = self._check_terminated()
        truncated = self._step_count >= self.max_steps

        info["reward_breakdown"] = reward_signal.to_dict()
        info["finding_fixed"] = finding_fixed
        info["findings_remaining"] = self._state.num_active_findings
        info["compliance"] = self._state.compliance_scores

        return obs, reward_signal.total, terminated, truncated, info

    def render(self) -> str | None:
        """Render environment state."""
        if self.render_mode == "human":
            print(f"\n--- Step {self._step_count} ---")
            print(f"Active findings: {self._state.num_active_findings}")
            print(f"Compliance: {self._state.compliance_scores}")
            print(f"Episode reward: {self._reward_calc.total_episode_reward:.2f}")
            return None
        elif self.render_mode == "ansi":
            lines = [
                f"Step: {self._step_count}",
                f"Active findings: {self._state.num_active_findings}",
                f"Compliance: {self._state.compliance_scores}",
                f"Episode reward: {self._reward_calc.total_episode_reward:.2f}",
            ]
            return "\n".join(lines)
        return None

    def _scan_environment(self) -> list[Finding]:
        """Run a scan to get current findings."""
        try:
            from sentinel.scanner.engine import ScanEngine
            engine = ScanEngine(
                session=self._session,
                region=self.region,
                endpoint_url=self.endpoint_url,
            )
            return engine.run_scan()
        except Exception as e:
            logger.warning("Scan failed, using synthetic findings: %s", e)
            return self._generate_synthetic_findings()

    def _generate_synthetic_findings(self) -> list[Finding]:
        """Generate synthetic findings for training when no AWS connection."""
        from sentinel.scanner.findings import RemediationAction, RemediationDifficulty

        synthetic = [
            Finding(
                rule_id="CIS-4.1", title="SG allows SSH from 0.0.0.0/0",
                description="Open SSH", severity="CRITICAL", service="EC2",
                resource_type="AWS::EC2::SecurityGroup", resource_id="sg-synthetic-001",
                remediation=RemediationAction(
                    action_id="restrict_sg_ssh", description="Restrict SSH",
                    service="EC2", api_call="ec2:RevokeSecurityGroupIngress",
                    difficulty=RemediationDifficulty.EASY,
                ),
            ),
            Finding(
                rule_id="CIS-2.1.3", title="S3 bucket not encrypted",
                description="No encryption", severity="HIGH", service="S3",
                resource_type="AWS::S3::Bucket", resource_id="bucket-synthetic-001",
                remediation=RemediationAction(
                    action_id="enable_s3_encryption", description="Enable encryption",
                    service="S3", api_call="s3:PutBucketEncryption",
                    difficulty=RemediationDifficulty.EASY,
                ),
            ),
            Finding(
                rule_id="CIS-2.1.4", title="S3 bucket public access not blocked",
                description="Public access", severity="CRITICAL", service="S3",
                resource_type="AWS::S3::Bucket", resource_id="bucket-synthetic-002",
                remediation=RemediationAction(
                    action_id="block_s3_public", description="Block public access",
                    service="S3", api_call="s3:PutPublicAccessBlock",
                    difficulty=RemediationDifficulty.EASY,
                ),
            ),
            Finding(
                rule_id="CIS-1.2", title="IAM user without MFA",
                description="No MFA", severity="HIGH", service="IAM",
                resource_type="AWS::IAM::User", resource_id="user-synthetic-001",
            ),
            Finding(
                rule_id="CIS-3.1", title="No multi-region CloudTrail",
                description="CloudTrail not enabled", severity="CRITICAL", service="CloudTrail",
                resource_type="AWS::CloudTrail::Trail", resource_id="trail-synthetic",
                remediation=RemediationAction(
                    action_id="enable_cloudtrail", description="Enable CloudTrail",
                    service="CloudTrail", api_call="cloudtrail:CreateTrail",
                    difficulty=RemediationDifficulty.MODERATE,
                ),
            ),
            Finding(
                rule_id="CIS-4.4", title="VPC flow logs disabled",
                description="No flow logs", severity="HIGH", service="VPC",
                resource_type="AWS::EC2::VPC", resource_id="vpc-synthetic-001",
                remediation=RemediationAction(
                    action_id="enable_vpc_flow_logs", description="Enable flow logs",
                    service="EC2", api_call="ec2:CreateFlowLogs",
                    difficulty=RemediationDifficulty.MODERATE,
                ),
            ),
            Finding(
                rule_id="CIS-RDS-1", title="RDS publicly accessible",
                description="Public RDS", severity="CRITICAL", service="RDS",
                resource_type="AWS::RDS::DBInstance", resource_id="rds-synthetic-001",
                remediation=RemediationAction(
                    action_id="disable_rds_public", description="Disable public access",
                    service="RDS", api_call="rds:ModifyDBInstance",
                    difficulty=RemediationDifficulty.MODERATE,
                ),
            ),
            Finding(
                rule_id="CIS-KMS-1", title="KMS key rotation disabled",
                description="No key rotation", severity="MEDIUM", service="KMS",
                resource_type="AWS::KMS::Key", resource_id="key-synthetic-001",
                remediation=RemediationAction(
                    action_id="enable_kms_rotation", description="Enable rotation",
                    service="KMS", api_call="kms:EnableKeyRotation",
                    difficulty=RemediationDifficulty.EASY,
                ),
            ),
            Finding(
                rule_id="CIS-EC2-2", title="EC2 instance not using IMDSv2",
                description="IMDSv1", severity="HIGH", service="EC2",
                resource_type="AWS::EC2::Instance", resource_id="i-synthetic-001",
                remediation=RemediationAction(
                    action_id="enforce_imdsv2", description="Enforce IMDSv2",
                    service="EC2", api_call="ec2:ModifyInstanceMetadataOptions",
                    difficulty=RemediationDifficulty.EASY,
                ),
            ),
            Finding(
                rule_id="CIS-1.5", title="Password policy weak",
                description="No uppercase requirement", severity="MEDIUM", service="IAM",
                resource_type="AWS::IAM::AccountPasswordPolicy", resource_id="password-policy",
                remediation=RemediationAction(
                    action_id="set_password_policy", description="Set strong policy",
                    service="IAM", api_call="iam:UpdateAccountPasswordPolicy",
                    difficulty=RemediationDifficulty.EASY,
                ),
            ),
        ]
        return synthetic

    def _compute_compliance(self) -> dict[str, float]:
        """Compute compliance scores based on remaining active findings."""
        total = max(len(self._findings), 1)
        fixed = total - self._state.num_active_findings
        base_score = (fixed / total) * 100.0

        # Slight variation per framework
        return {
            "cis": min(base_score * 1.0, 100.0),
            "soc2": min(base_score * 0.95, 100.0),
            "hipaa": min(base_score * 0.9, 100.0),
        }

    def _run_healthcheck(self) -> tuple[bool, bool]:
        """
        Run post-remediation healthcheck.

        Returns:
            (healthcheck_passed, outage_detected)
        """
        # In simulation mode, healthchecks always pass
        # In production, this would verify services are still operational
        try:
            from sentinel.twin.healthcheck import HealthChecker
            if self._session and self.endpoint_url:
                checker = HealthChecker(self._session, self.region)
                result = checker.run_checks()
                return result.all_passed, result.has_outage
        except Exception:
            pass
        return True, False

    def _check_terminated(self) -> bool:
        """Check if episode should terminate."""
        # Terminate when all findings are fixed
        return self._state.num_active_findings == 0

    def get_remediation_history(self) -> list[dict[str, Any]]:
        """Get the remediation history for this episode."""
        return list(self._remediation_history)
