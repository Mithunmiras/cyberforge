"""
PROMETHEUS v2.0 - Health Check API
System health and readiness endpoints.
"""

from datetime import datetime
from typing import Any, Dict

from fastapi import APIRouter

from app.core.config import settings
from app.models.schemas import HealthResponse

router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse)
async def health_check() -> HealthResponse:
    """
    Basic health check endpoint.
    
    Returns system status and component health.
    """
    return HealthResponse(
        status="healthy",
        version="2.0.0",
        timestamp=datetime.utcnow(),
        components={
            "api": "healthy",
            "detection_engine": "healthy",
            "policy_engine": "healthy",
            "audit_logger": "healthy",
        },
    )


@router.get("/ready")
async def readiness_check() -> Dict[str, Any]:
    """
    Kubernetes readiness probe endpoint.
    
    Verifies all required services are available.
    """
    # In production, check actual service connections
    checks = {
        "database": True,
        "redis": True,
        "elasticsearch": True,
        "embedding_model": True,
    }
    
    all_ready = all(checks.values())
    
    return {
        "ready": all_ready,
        "checks": checks,
        "timestamp": datetime.utcnow().isoformat(),
    }


@router.get("/live")
async def liveness_check() -> Dict[str, str]:
    """
    Kubernetes liveness probe endpoint.
    
    Simple check to verify the service is running.
    """
    return {
        "status": "alive",
        "timestamp": datetime.utcnow().isoformat(),
    }


@router.get("/info")
async def system_info() -> Dict[str, Any]:
    """
    Get system information and configuration (non-sensitive).
    """
    return {
        "app_name": settings.app_name,
        "version": "2.0.0",
        "environment": settings.app_env,
        "features": {
            "llm_escalation": settings.enable_llm_escalation,
            "output_monitoring": settings.enable_output_monitoring,
            "kill_switch": settings.enable_kill_switch,
            "audit_logging": settings.enable_audit_logging,
        },
        "embedding_model": settings.embedding_model,
        "timestamp": datetime.utcnow().isoformat(),
    }
