"""
FastAPI server for SENTINEL.

Provides REST API for scanning, training, remediation, and compliance.
"""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from sentinel.api.routes import router

app = FastAPI(
    title="SENTINEL API",
    description="Autonomous Cloud Security Posture Remediation with Reinforcement Learning",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

# CORS for dashboard
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000", "*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router, prefix="/api/v1")


@app.get("/health")
async def health_check() -> dict[str, str]:
    """Health check endpoint."""
    return {"status": "healthy", "service": "sentinel"}
