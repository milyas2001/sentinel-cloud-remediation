.PHONY: help install dev lint test train-ppo train-gnn scan dashboard api twin clean docker

PYTHON := python3
PIP := pip3
VENV := .venv

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

install: ## Install production dependencies
	$(PIP) install -e .

dev: ## Install development dependencies
	$(PIP) install -e ".[dev]"
	pre-commit install

lint: ## Run linters
	ruff check src/ tests/ ml/
	ruff format --check src/ tests/ ml/
	mypy src/sentinel/

format: ## Auto-format code
	ruff check --fix src/ tests/ ml/
	ruff format src/ tests/ ml/

test: ## Run tests
	pytest tests/ -v --tb=short --cov=sentinel --cov-report=term-missing

test-ci: ## Run tests for CI
	pytest tests/ -v --tb=short --cov=sentinel --cov-report=xml --junitxml=report.xml

# ── ML Training ──────────────────────────────────────────────
train-ppo: ## Train PPO agent
	$(PYTHON) ml/train_ppo.py

train-gnn: ## Train blast radius GNN
	$(PYTHON) ml/train_gnn.py

# ── Application ──────────────────────────────────────────────
scan: ## Run CIS benchmark scan
	sentinel scan --profile default

api: ## Start FastAPI server
	sentinel serve --host 0.0.0.0 --port 8000

dashboard: ## Start React dashboard
	cd dashboard && npm install && npm run dev

# ── Infrastructure ───────────────────────────────────────────
twin-up: ## Start LocalStack digital twin
	docker-compose -f deploy/docker-compose.yml up -d localstack

twin-down: ## Stop LocalStack digital twin
	docker-compose -f deploy/docker-compose.yml down

docker: ## Build Docker image
	docker build -t sentinel:latest -f deploy/Dockerfile .

docker-compose: ## Start full stack with Docker Compose
	docker-compose -f deploy/docker-compose.yml up --build

# ── Cleanup ──────────────────────────────────────────────────
clean: ## Remove build artifacts
	rm -rf build/ dist/ *.egg-info .pytest_cache .mypy_cache .ruff_cache htmlcov/
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
