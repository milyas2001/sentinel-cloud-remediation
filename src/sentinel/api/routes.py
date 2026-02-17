"""
API routes for SENTINEL.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, BackgroundTasks, HTTPException, Query
from pydantic import BaseModel

router = APIRouter()

# ── Request / Response Models ────────────────────────────────────────────────


class ScanRequest(BaseModel):
    profile: str = "default"
    region: str = "us-east-1"
    endpoint_url: str | None = None
    services: list[str] | None = None
    rule_ids: list[str] | None = None


class TrainRequest(BaseModel):
    total_timesteps: int = 50_000
    learning_rate: float = 3e-4
    batch_size: int = 64
    gamma: float = 0.99
    endpoint_url: str = "http://localhost:4566"


class RemediateRequest(BaseModel):
    model_path: str = "ml/checkpoints/ppo_sentinel.zip"
    dry_run: bool = True
    endpoint_url: str | None = None


class BlastRadiusRequest(BaseModel):
    resource_id: str
    action_type: str


class FindingResponse(BaseModel):
    rule_id: str
    title: str
    severity: str
    service: str
    resource_id: str | None
    description: str


class ComplianceResponse(BaseModel):
    scores: dict[str, float]
    overall_score: float
    total_findings: int


# ── State ────────────────────────────────────────────────────────────────────

_training_status: dict[str, Any] = {"status": "idle", "metrics": {}}
_last_scan_findings: list[Any] = []


# ── Scan Routes ──────────────────────────────────────────────────────────────


@router.post("/scan", response_model=list[FindingResponse])
async def run_scan(request: ScanRequest) -> list[dict[str, Any]]:
    """Run a CIS benchmark scan."""
    global _last_scan_findings

    from sentinel.scanner.engine import ScanEngine

    engine = ScanEngine(
        profile=request.profile,
        region=request.region,
        endpoint_url=request.endpoint_url,
    )
    findings = engine.run_scan(
        rule_ids=request.rule_ids,
        services=request.services,
    )
    _last_scan_findings = findings

    return [
        {
            "rule_id": f.rule_id,
            "title": f.title,
            "severity": f.severity,
            "service": f.service,
            "resource_id": f.resource_id,
            "description": f.description,
        }
        for f in findings
    ]


@router.get("/scan/rules")
async def list_rules() -> list[dict[str, str]]:
    """List all available CIS rules."""
    from sentinel.scanner.engine import ScanEngine

    engine = ScanEngine()
    return engine.get_available_rules()


@router.get("/scan/findings")
async def get_findings() -> list[dict[str, Any]]:
    """Get findings from the last scan."""
    return [f.to_dict() for f in _last_scan_findings]


# ── Training Routes ──────────────────────────────────────────────────────────


@router.post("/train")
async def start_training(
    request: TrainRequest, background_tasks: BackgroundTasks
) -> dict[str, str]:
    """Start PPO agent training in background."""
    global _training_status
    if _training_status["status"] == "running":
        raise HTTPException(status_code=409, detail="Training already in progress")

    _training_status = {"status": "running", "started_at": datetime.utcnow().isoformat()}
    background_tasks.add_task(_run_training, request)

    return {"status": "training_started", "message": "PPO training initiated"}


async def _run_training(request: TrainRequest) -> None:
    """Background training task."""
    global _training_status
    try:
        from sentinel.agent.trainer import Trainer

        trainer = Trainer(
            total_timesteps=request.total_timesteps,
            endpoint_url=request.endpoint_url,
            learning_rate=request.learning_rate,
            batch_size=request.batch_size,
            gamma=request.gamma,
        )
        metrics = await asyncio.to_thread(trainer.train)
        _training_status = {
            "status": "completed",
            "metrics": metrics,
            "completed_at": datetime.utcnow().isoformat(),
        }
    except Exception as e:
        _training_status = {
            "status": "failed",
            "error": str(e),
            "failed_at": datetime.utcnow().isoformat(),
        }


@router.get("/train/status")
async def training_status() -> dict[str, Any]:
    """Get current training status."""
    return _training_status


# ── Remediation Routes ───────────────────────────────────────────────────────


@router.post("/remediate")
async def run_remediation(request: RemediateRequest) -> dict[str, Any]:
    """Run autonomous remediation using trained PPO agent."""
    from sentinel.agent.environment import CloudSecurityEnv
    from sentinel.agent.ppo_agent import SentinelPPOAgent

    model_path = Path(request.model_path)
    if not model_path.exists():
        raise HTTPException(status_code=404, detail=f"Model not found: {model_path}")

    env = CloudSecurityEnv(endpoint_url=request.endpoint_url)
    agent = SentinelPPOAgent.load(model_path, env=env)

    obs, info = env.reset()
    total_reward = 0.0
    steps = 0
    actions_taken: list[dict[str, Any]] = []

    while True:
        action, _ = agent.predict(obs, deterministic=True)
        obs, reward, terminated, truncated, step_info = env.step(action)
        total_reward += reward
        steps += 1
        actions_taken.append({
            "step": steps,
            "action": step_info.get("action_name", "unknown"),
            "reward": float(reward),
            "finding_fixed": step_info.get("finding_fixed", False),
        })
        if terminated or truncated:
            break

    return {
        "total_reward": total_reward,
        "steps": steps,
        "actions": actions_taken,
        "dry_run": request.dry_run,
        "findings_remaining": step_info.get("findings_remaining", 0),
    }


# ── Compliance Routes ────────────────────────────────────────────────────────


@router.get("/compliance/scores")
async def compliance_scores(
    frameworks: str = Query(default="cis,soc2,hipaa"),
) -> ComplianceResponse:
    """Get current compliance scores."""
    from sentinel.compliance.scoreboard import ComplianceScoreboard

    framework_list = [f.strip() for f in frameworks.split(",")]
    scoreboard = ComplianceScoreboard()
    scores = scoreboard.calculate_scores(_last_scan_findings, framework_list)

    overall = sum(scores.values()) / max(len(scores), 1)

    return ComplianceResponse(
        scores=scores,
        overall_score=overall,
        total_findings=len(_last_scan_findings),
    )


@router.get("/compliance/report")
async def compliance_report(
    frameworks: str = Query(default="cis,soc2,hipaa"),
) -> dict[str, Any]:
    """Get detailed compliance report."""
    from sentinel.compliance.scoreboard import ComplianceScoreboard

    framework_list = [f.strip() for f in frameworks.split(",")]
    scoreboard = ComplianceScoreboard()
    return scoreboard.get_detailed_report(_last_scan_findings, framework_list)


@router.get("/compliance/trend")
async def compliance_trend(
    last_n: int = Query(default=30, ge=1, le=365),
) -> list[dict[str, Any]]:
    """Get compliance score trend over time."""
    from sentinel.compliance.scoreboard import ComplianceScoreboard

    scoreboard = ComplianceScoreboard()
    return scoreboard.get_trend(last_n)


# ── Blast Radius Routes ─────────────────────────────────────────────────────


@router.post("/blast-radius")
async def predict_blast_radius(request: BlastRadiusRequest) -> dict[str, Any]:
    """Predict blast radius for a remediation action."""
    from sentinel.blast.predictor import BlastRadiusPredictor

    predictor = BlastRadiusPredictor()
    prediction = predictor.predict(
        resource_id=request.resource_id,
        action_type=request.action_type,
    )
    return prediction.to_dict()


# ── Digital Twin Routes ──────────────────────────────────────────────────────


@router.get("/twin/health")
async def twin_health() -> dict[str, Any]:
    """Check digital twin (LocalStack) health."""
    from sentinel.twin.simulator import DigitalTwinManager

    twin = DigitalTwinManager()
    healthy = twin.is_healthy()
    return {"healthy": healthy, "endpoint": twin.endpoint_url}


@router.post("/twin/setup")
async def setup_twin() -> dict[str, Any]:
    """Setup vulnerable environment in digital twin for training."""
    from sentinel.twin.simulator import DigitalTwinManager

    twin = DigitalTwinManager()
    if not twin.is_healthy():
        raise HTTPException(status_code=503, detail="LocalStack is not running")

    manifest = twin.setup_vulnerable_environment()
    return {"status": "created", "resources": manifest}


@router.post("/twin/reset")
async def reset_twin() -> dict[str, str]:
    """Reset the digital twin environment."""
    from sentinel.twin.simulator import DigitalTwinManager

    twin = DigitalTwinManager()
    twin.reset()
    return {"status": "reset_complete"}
