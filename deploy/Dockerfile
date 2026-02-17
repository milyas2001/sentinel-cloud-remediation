FROM python:3.11-slim AS base

WORKDIR /app

# System dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Python dependencies
COPY pyproject.toml .
RUN pip install --no-cache-dir -e .

# Copy source
COPY src/ src/
COPY ml/ ml/

# Create non-root user
RUN useradd --create-home sentinel
USER sentinel

EXPOSE 8000

# Default: run the API server
CMD ["uvicorn", "sentinel.api.server:app", "--host", "0.0.0.0", "--port", "8000"]
