"""
PROMETHEUS v2.0 - Main Application
Zero-Trust AI Governance Platform for Enterprise Generative AI
"""

from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api import (
    dashboard_router,
    governance_router,
    health_router,
    policies_router,
)
from app.core.config import settings
from app.core.exceptions import PrometheusException
from app.core.logging import get_logger, setup_logging

# Initialize logging
setup_logging()
logger = get_logger("prometheus.main")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifespan manager."""
    logger.info(
        "Starting PROMETHEUS v2.0",
        environment=settings.app_env,
    )
    
    # Startup tasks
    # - Initialize detection agents
    # - Load policies
    # - Connect to databases
    # - Warm up embedding model cache
    
    yield
    
    # Shutdown tasks
    logger.info("Shutting down PROMETHEUS")


# Create FastAPI application
app = FastAPI(
    title="PROMETHEUS v2.0",
    description="""
    ## Zero-Trust AI Governance Platform
    
    PROMETHEUS is an enterprise-grade security platform that enforces real-time,
    policy-driven control over Generative AI interactions.
    
    ### Key Features
    
    - **Zero-Trust Architecture**: Every request is verified, no implicit trust
    - **Multi-Agent Detection**: Layered security with specialized agents
    - **OEM Policy Control**: Centralized policy definition and enforcement
    - **Real-Time Monitoring**: Live dashboard and alerting
    - **Full Audit Trail**: Complete logging for compliance
    
    ### API Sections
    
    - **Governance**: Core proxy endpoints for AI request processing
    - **Policies**: OEM policy management and configuration
    - **Dashboard**: Real-time metrics and monitoring
    - **Health**: System health and readiness checks
    """,
    version="2.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    lifespan=lifespan,
)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Exception handlers
@app.exception_handler(PrometheusException)
async def prometheus_exception_handler(
    request: Request,
    exc: PrometheusException,
) -> JSONResponse:
    """Handle PROMETHEUS-specific exceptions."""
    logger.warning(
        "PROMETHEUS exception",
        error_code=exc.error_code,
        message=exc.message,
        path=request.url.path,
    )
    return JSONResponse(
        status_code=exc.status_code,
        content=exc.to_dict(),
    )


@app.exception_handler(Exception)
async def global_exception_handler(
    request: Request,
    exc: Exception,
) -> JSONResponse:
    """Handle unexpected exceptions."""
    logger.error(
        "Unhandled exception",
        error=str(exc),
        path=request.url.path,
    )
    return JSONResponse(
        status_code=500,
        content={
            "error": "INTERNAL_ERROR",
            "message": "An unexpected error occurred",
        },
    )


# Register routers
app.include_router(health_router)
app.include_router(governance_router)
app.include_router(policies_router)
app.include_router(dashboard_router)


# Root endpoint
@app.get("/", tags=["Root"])
async def root() -> dict:
    """Root endpoint with API information."""
    return {
        "name": "PROMETHEUS v2.0",
        "description": "Zero-Trust AI Governance Platform",
        "version": "2.0.0",
        "docs": "/docs",
        "health": "/health",
    }


if __name__ == "__main__":
    import uvicorn
    
    uvicorn.run(
        "app.main:app",
        host=settings.host,
        port=settings.port,
        reload=settings.debug,
        workers=1 if settings.debug else settings.workers,
    )
