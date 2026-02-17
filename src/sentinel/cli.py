"""
SENTINEL CLI -- command-line interface for scanning, training, and serving.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn

console = Console()

BANNER = r"""
 ____  _____ _   _ _____ ___ _   _ _____ _
/ ___|| ____| \ | |_   _|_ _| \ | | ____| |
\___ \|  _| |  \| | | |  | ||  \| |  _| | |
 ___) | |___| |\  | | |  | || |\  | |___| |___
|____/|_____|_| \_| |_| |___|_| \_|_____|_____|

  Autonomous Cloud Security Posture Remediation
  Powered by Reinforcement Learning
"""


@click.group()
@click.version_option(version="1.0.0", prog_name="sentinel")
def main() -> None:
    """SENTINEL -- Autonomous Cloud Security Posture Remediation with RL."""
    pass


@main.command()
@click.option("--profile", default="default", help="AWS profile name")
@click.option("--region", default="us-east-1", help="AWS region")
@click.option("--output", type=click.Choice(["table", "json", "rich"]), default="rich")
@click.option("--endpoint-url", default=None, help="Custom endpoint (e.g. LocalStack)")
@click.option("--frameworks", default="cis", help="Comma-separated compliance frameworks")
def scan(
    profile: str,
    region: str,
    output: str,
    endpoint_url: str | None,
    frameworks: str,
) -> None:
    """Run CIS Benchmark scan against AWS account."""
    console.print(Panel(BANNER, style="bold cyan", expand=False))

    from sentinel.scanner.engine import ScanEngine

    engine = ScanEngine(
        profile=profile,
        region=region,
        endpoint_url=endpoint_url,
    )

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("Scanning AWS resources...", total=None)
        findings = engine.run_scan()
        progress.update(task, completed=True, description="Scan complete")

    if output == "json":
        click.echo(json.dumps([f.to_dict() for f in findings], indent=2, default=str))
    elif output == "table":
        _print_findings_table(findings)
    else:
        _print_findings_rich(findings)

    # Compliance scoring
    framework_list = [f.strip() for f in frameworks.split(",")]
    _print_compliance_scores(findings, framework_list)


@main.command()
@click.option("--episodes", default=500, help="Number of training episodes")
@click.option("--timesteps", default=50_000, help="Total training timesteps")
@click.option("--checkpoint-dir", default="ml/checkpoints", help="Checkpoint directory")
@click.option("--endpoint-url", default="http://localhost:4566", help="LocalStack endpoint")
def train(
    episodes: int,
    timesteps: int,
    checkpoint_dir: str,
    endpoint_url: str,
) -> None:
    """Train PPO agent on cloud security environment."""
    console.print(Panel(BANNER, style="bold green", expand=False))
    console.print("[bold green]Starting PPO training...[/]")

    from sentinel.agent.trainer import Trainer

    trainer = Trainer(
        total_timesteps=timesteps,
        checkpoint_dir=Path(checkpoint_dir),
        endpoint_url=endpoint_url,
    )

    trainer.train()
    console.print("[bold green]Training complete![/]")


@main.command()
@click.option("--host", default="0.0.0.0", help="Server host")
@click.option("--port", default=8000, help="Server port")
@click.option("--reload", is_flag=True, help="Enable auto-reload")
def serve(host: str, port: int, reload: bool) -> None:
    """Start the SENTINEL FastAPI server."""
    console.print(Panel(BANNER, style="bold blue", expand=False))
    console.print(f"[bold blue]Starting API server on {host}:{port}...[/]")

    import uvicorn

    uvicorn.run(
        "sentinel.api.server:app",
        host=host,
        port=port,
        reload=reload,
    )


@main.command()
@click.option("--endpoint-url", default="http://localhost:4566", help="LocalStack endpoint")
@click.option("--region", default="us-east-1", help="AWS region")
@click.option("--profile", default="default", help="AWS profile")
def mirror(endpoint_url: str, region: str, profile: str) -> None:
    """Mirror production AWS state to LocalStack digital twin."""
    console.print(Panel(BANNER, style="bold magenta", expand=False))
    console.print("[bold magenta]Mirroring production to digital twin...[/]")

    from sentinel.twin.mirror import ProductionMirror

    m = ProductionMirror(
        production_profile=profile,
        production_region=region,
        localstack_endpoint=endpoint_url,
    )
    m.mirror_all()
    console.print("[bold magenta]Mirror complete![/]")


@main.command()
@click.option("--model-path", default="ml/checkpoints/ppo_sentinel.zip", help="Trained model path")
@click.option("--dry-run", is_flag=True, help="Simulate only, no changes")
@click.option("--endpoint-url", default=None, help="Custom endpoint URL")
def remediate(model_path: str, dry_run: bool, endpoint_url: str | None) -> None:
    """Run autonomous remediation using trained PPO agent."""
    console.print(Panel(BANNER, style="bold red", expand=False))

    from sentinel.agent.ppo_agent import SentinelPPOAgent
    from sentinel.agent.environment import CloudSecurityEnv

    mode = "DRY RUN" if dry_run else "LIVE"
    console.print(f"[bold red]Running autonomous remediation ({mode})...[/]")

    env = CloudSecurityEnv(endpoint_url=endpoint_url)
    agent = SentinelPPOAgent.load(model_path, env=env)

    obs, _ = env.reset()
    total_reward = 0.0
    steps = 0

    while True:
        action, _ = agent.predict(obs, deterministic=True)
        obs, reward, terminated, truncated, info = env.step(action)
        total_reward += reward
        steps += 1

        if info.get("action_name"):
            console.print(
                f"  Step {steps}: {info['action_name']} -> reward={reward:.2f}"
            )

        if terminated or truncated:
            break

    console.print(f"\n[bold]Total reward: {total_reward:.2f} over {steps} steps[/]")


def _print_findings_rich(findings: list) -> None:
    """Print findings using Rich panels."""
    severity_colors = {
        "CRITICAL": "red",
        "HIGH": "bright_red",
        "MEDIUM": "yellow",
        "LOW": "blue",
        "INFO": "dim",
    }

    counts: dict[str, int] = {}
    for f in findings:
        sev = f.severity.upper()
        counts[sev] = counts.get(sev, 0) + 1

    summary = Table(title="Scan Summary", show_header=True)
    summary.add_column("Severity", style="bold")
    summary.add_column("Count", justify="right")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        c = counts.get(sev, 0)
        color = severity_colors.get(sev, "white")
        summary.add_row(f"[{color}]{sev}[/]", str(c))
    summary.add_row("[bold]TOTAL[/]", f"[bold]{len(findings)}[/]")
    console.print(summary)

    for f in findings:
        color = severity_colors.get(f.severity.upper(), "white")
        console.print(
            Panel(
                f"[bold]{f.title}[/]\n"
                f"Rule: {f.rule_id}\n"
                f"Resource: {f.resource_id}\n"
                f"Severity: [{color}]{f.severity}[/]\n"
                f"Description: {f.description}",
                border_style=color,
            )
        )


def _print_findings_table(findings: list) -> None:
    """Print findings as a Rich table."""
    table = Table(title="SENTINEL Scan Findings", show_lines=True)
    table.add_column("Rule", style="cyan", width=20)
    table.add_column("Severity", width=10)
    table.add_column("Resource", style="green", width=30)
    table.add_column("Title", width=40)

    severity_colors = {
        "CRITICAL": "red",
        "HIGH": "bright_red",
        "MEDIUM": "yellow",
        "LOW": "blue",
    }

    for f in findings:
        color = severity_colors.get(f.severity.upper(), "white")
        table.add_row(
            f.rule_id,
            f"[{color}]{f.severity}[/]",
            f.resource_id or "N/A",
            f.title,
        )

    console.print(table)


def _print_compliance_scores(findings: list, frameworks: list[str]) -> None:
    """Print compliance scores for selected frameworks."""
    from sentinel.compliance.scoreboard import ComplianceScoreboard

    scoreboard = ComplianceScoreboard()
    scores = scoreboard.calculate_scores(findings, frameworks)

    table = Table(title="Compliance Scores", show_header=True)
    table.add_column("Framework", style="bold cyan")
    table.add_column("Score", justify="right")
    table.add_column("Status", justify="center")

    for framework, score in scores.items():
        pct = f"{score:.1f}%"
        if score >= 90:
            status = "[bold green]PASS[/]"
        elif score >= 70:
            status = "[bold yellow]WARN[/]"
        else:
            status = "[bold red]FAIL[/]"
        table.add_row(framework.upper(), pct, status)

    console.print(table)


if __name__ == "__main__":
    main()
