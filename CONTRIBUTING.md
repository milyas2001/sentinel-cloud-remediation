# Contributing to SENTINEL

Thank you for considering contributing to SENTINEL! This guide will help you get started with the development workflow and ensure consistency across the project.

---

## Table of Contents

- [Prerequisites](#prerequisites)
- [Development Setup](#development-setup)
- [Development Workflow](#development-workflow)
- [Code Style](#code-style)
- [Commit Convention](#commit-convention)
- [Pull Requests](#pull-requests)
- [Issue Reporting](#issue-reporting)
- [License Agreement](#license-agreement)

---

## Prerequisites

Before you begin, ensure you have the following installed:

| Tool | Version | Purpose |
|------|---------|---------|
| **Python** | 3.11+ | Core backend, RL agent, scanner |
| **Node.js** | 20+ | React dashboard |
| **Docker** | Latest | LocalStack digital twin |
| **Git** | Latest | Version control |

---

## Development Setup

### 1. Fork and Clone

```bash
git clone https://github.com/<your-username>/sentinel.git
cd sentinel
```

### 2. Install Dependencies

```bash
# Install Python package in editable mode with dev dependencies
pip install -e ".[dev]"

# Install dashboard dependencies
cd dashboard && npm install && cd ..
```

### 3. Start LocalStack Digital Twin

```bash
make twin-up
```

### 4. Verify Setup

```bash
# Run the full test suite
make test

# Run a quick CIS scan against LocalStack
sentinel scan --profile default --output json
```

---

## Development Workflow

1. **Create a branch** from `main`:
   ```bash
   git checkout -b feat/your-feature-name
   ```

2. **Make your changes** with appropriate tests.

3. **Run checks locally** before pushing:
   ```bash
   make lint      # Code style checks
   make test      # Full test suite
   make typecheck # Type checking
   ```

4. **Push and open a PR** against `main`.

---

## Code Style

All Python code must pass the following tools. These are enforced in CI:

| Tool | Purpose | Config |
|------|---------|--------|
| **Black** | Code formatting | `pyproject.toml` |
| **isort** | Import sorting | `pyproject.toml` |
| **mypy** | Static type checking | `pyproject.toml` |
| **ruff** | Linting | `pyproject.toml` |

### Running Formatters

```bash
# Auto-format code
black src/ tests/
isort src/ tests/

# Check without modifying
black --check src/ tests/
isort --check-only src/ tests/

# Lint
ruff check src/ tests/

# Type check
mypy src/
```

### TypeScript (Dashboard)

The React dashboard follows ESLint and Prettier conventions. Run:

```bash
cd dashboard
npm run lint
npm run format
```

---

## Commit Convention

This project follows [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/). Every commit message must follow this format:

```
<type>(<scope>): <description>

[optional body]

[optional footer(s)]
```

### Types

| Type | Description |
|------|-------------|
| `feat` | New feature |
| `fix` | Bug fix |
| `docs` | Documentation only |
| `style` | Formatting, no code change |
| `refactor` | Code change that neither fixes a bug nor adds a feature |
| `perf` | Performance improvement |
| `test` | Adding or updating tests |
| `build` | Build system or external dependencies |
| `ci` | CI configuration |
| `chore` | Other changes that don't modify src or test files |

### Scopes

Use the relevant module: `scanner`, `agent`, `twin`, `blast`, `compliance`, `api`, `dashboard`, `ml`, `deploy`.

### Examples

```
feat(agent): add curriculum learning for PPO training
fix(scanner): correct S3 bucket policy evaluation for wildcards
docs(readme): update architecture diagram with GNN module
test(blast): add integration tests for GAT blast radius predictor
```

---

## Pull Requests

1. Fill out the [PR template](/.github/PULL_REQUEST_TEMPLATE.md) completely.
2. Ensure all CI checks pass (lint, type check, tests).
3. Link related issues using `Closes #123` or `Fixes #123`.
4. Keep PRs focused -- one feature or fix per PR.
5. Add or update tests for any code changes.
6. Update documentation if you change public APIs or behavior.

### Review Process

- At least one maintainer approval is required.
- Reviewers may request changes -- please address feedback promptly.
- Squash merging is preferred for clean history.

---

## Issue Reporting

- Use the appropriate [issue template](/.github/ISSUE_TEMPLATE/) for bug reports and feature requests.
- Search existing issues before opening a new one.
- Provide as much context as possible -- logs, steps to reproduce, environment details.

---

## License Agreement

By contributing to SENTINEL, you agree that your contributions will be licensed under the [MIT License](LICENSE) that covers this project.

All new files must include the appropriate license header or reference. Your contribution implies you have the right to submit it under this license.

---

Thank you for helping make SENTINEL better!
