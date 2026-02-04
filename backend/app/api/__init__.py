"""
PROMETHEUS v2.0 - API Module
"""

from app.api.governance import router as governance_router
from app.api.policies import router as policies_router
from app.api.dashboard import router as dashboard_router
from app.api.health import router as health_router

__all__ = [
    "governance_router",
    "policies_router",
    "dashboard_router",
    "health_router",
]
