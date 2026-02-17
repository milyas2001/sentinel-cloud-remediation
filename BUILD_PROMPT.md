You are building SENTINEL — Autonomous Cloud Security Posture Remediation with Reinforcement Learning.
Build it in the current directory: /Users/cdmstudent/Documents/myprojects-cc/sentinel/

An RL-powered autonomous cloud security remediation system with digital twin safety net.

CREATE A COMPLETE, PRODUCTION-GRADE PROJECT:

## Directory Structure
```
sentinel/
├── README.md
├── pyproject.toml
├── src/
│   └── sentinel/
│       ├── __init__.py
│       ├── cli.py
│       ├── scanner/
│       │   ├── __init__.py
│       │   ├── engine.py        # CIS Benchmark scanner
│       │   ├── aws_rules.py     # AWS CIS rules (50+)
│       │   ├── azure_rules.py
│       │   ├── temporal.py      # Temporal context (CloudTrail)
│       │   └── findings.py      # Finding data model
│       ├── agent/
│       │   ├── __init__.py
│       │   ├── environment.py   # Gymnasium cloud environment
│       │   ├── ppo_agent.py     # PPO RL agent
│       │   ├── state.py         # State representation
│       │   ├── actions.py       # Action space definition
│       │   ├── rewards.py       # Reward function
│       │   └── trainer.py       # Training loop
│       ├── twin/
│       │   ├── __init__.py
│       │   ├── simulator.py     # LocalStack digital twin
│       │   ├── mirror.py        # Production mirror
│       │   └── healthcheck.py   # Post-remediation health checks
│       ├── blast/
│       │   ├── __init__.py
│       │   ├── gnn.py           # GNN blast radius predictor
│       │   ├── graph.py         # Cloud resource dependency graph
│       │   └── predictor.py     # Blast radius prediction
│       ├── compliance/
│       │   ├── __init__.py
│       │   ├── scoreboard.py    # Compliance scoreboard
│       │   ├── cis.py
│       │   ├── soc2.py
│       │   └── hipaa.py
│       └── api/
│           ├── __init__.py
│           ├── server.py        # FastAPI server
│           └── routes.py
├── ml/
│   ├── train_ppo.py
│   ├── train_gnn.py
│   └── evaluate.py
├── dashboard/
│   ├── package.json
│   ├── src/
│   │   ├── App.tsx
│   │   └── components/
│   │       ├── ComplianceScore.tsx
│   │       ├── RemediationTimeline.tsx
│   │       ├── BlastRadiusGraph.tsx
│   │       ├── DigitalTwinStatus.tsx
│   │       └── RLTrainingProgress.tsx
│   ├── tailwind.config.js
│   └── vite.config.ts
├── deploy/
│   ├── docker-compose.yml
│   ├── terraform/
│   │   ├── main.tf
│   │   └── variables.tf
│   └── Dockerfile
├── tests/
├── .github/workflows/ci.yml
├── .gitignore
├── LICENSE
└── Makefile
```

## Key Requirements:
1. Real PPO implementation using Stable Baselines3
2. Custom Gymnasium environment for cloud remediation
3. GNN blast radius predictor using PyTorch Geometric
4. 50+ real CIS Benchmark rules for AWS
5. LocalStack digital twin simulator
6. FastAPI server with compliance dashboard
7. Professional dark-themed dashboard
