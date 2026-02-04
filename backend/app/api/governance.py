"""
PROMETHEUS v2.0 - Governance API Router
Main API endpoints for the zero-trust AI governance proxy.
"""

from datetime import datetime
from typing import Any, Dict, Optional
import time

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse

from app.agents.coordinator import DetectionCoordinatorAgent
from app.agents.audit import AuditExplainabilityAgent
from app.agents.output_monitor import OutputMonitoringAgent
from app.core.config import settings
from app.core.exceptions import (
    PolicyViolationError,
    RateLimitExceeded,
    SecurityThreatDetected,
    OutputBlockedError,
)
from app.core.logging import get_logger, audit_logger
from app.core.security import generate_request_id, HashingService
from app.models.schemas import (
    EnforcementAction,
    EnforcementDecision,
    ErrorResponse,
    PromptRequest,
    PromptResponse,
    RequestStatus,
)

router = APIRouter(prefix="/api/v1/governance", tags=["Governance"])
logger = get_logger("prometheus.api.governance")

# Initialize agents (in production, use dependency injection)
coordinator: Optional[DetectionCoordinatorAgent] = None
audit_agent: Optional[AuditExplainabilityAgent] = None
output_monitor: Optional[OutputMonitoringAgent] = None


async def get_coordinator() -> DetectionCoordinatorAgent:
    """Get or initialize the detection coordinator."""
    global coordinator
    if coordinator is None:
        coordinator = DetectionCoordinatorAgent()
        await coordinator.initialize()
    return coordinator


async def get_audit_agent() -> AuditExplainabilityAgent:
    """Get the audit agent."""
    global audit_agent
    if audit_agent is None:
        audit_agent = AuditExplainabilityAgent()
    return audit_agent


async def get_output_monitor() -> OutputMonitoringAgent:
    """Get or initialize the output monitor."""
    global output_monitor
    if output_monitor is None:
        output_monitor = OutputMonitoringAgent()
        await output_monitor.initialize()
    return output_monitor


def extract_context(
    request: Request,
    x_user_id: str = Header(None),
    x_tenant_id: str = Header(None),
    x_user_roles: str = Header(None),
    x_data_classification: str = Header(None),
) -> Dict[str, Any]:
    """Extract request context from headers."""
    return {
        "user_id": x_user_id or "anonymous",
        "tenant_id": x_tenant_id or "default",
        "roles": x_user_roles.split(",") if x_user_roles else ["tier2_user"],
        "data_classification": x_data_classification or "internal",
        "source_ip": request.client.host if request.client else "unknown",
        "user_agent": request.headers.get("user-agent", "unknown"),
    }


@router.post(
    "/process",
    response_model=PromptResponse,
    responses={
        403: {"model": ErrorResponse, "description": "Request blocked"},
        429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
        500: {"model": ErrorResponse, "description": "Internal error"},
    },
)
async def process_prompt(
    prompt_request: PromptRequest,
    request: Request,
    x_user_id: str = Header(None, alias="X-User-ID"),
    x_tenant_id: str = Header(None, alias="X-Tenant-ID"),
    x_user_roles: str = Header(None, alias="X-User-Roles"),
    x_data_classification: str = Header(None, alias="X-Data-Classification"),
) -> PromptResponse:
    """
    Process a prompt through the PROMETHEUS governance pipeline.
    
    This endpoint:
    1. Validates the incoming request
    2. Routes through multi-agent detection
    3. Applies policy enforcement
    4. Returns governed response or blocks malicious requests
    
    All requests are logged for audit and compliance.
    """
    start_time = time.perf_counter()
    request_id = generate_request_id()
    
    # Extract context
    context = {
        "user_id": x_user_id or "anonymous",
        "tenant_id": x_tenant_id or "default",
        "roles": x_user_roles.split(",") if x_user_roles else ["tier2_user"],
        "data_classification": x_data_classification or "internal",
        "source_ip": request.client.host if request.client else "unknown",
        "user_agent": request.headers.get("user-agent", "unknown"),
    }

    logger.info(
        "Processing governance request",
        request_id=request_id,
        user_id=context["user_id"],
        tenant_id=context["tenant_id"],
    )

    # Log the incoming request
    audit_logger.log_request(
        request_id=request_id,
        user_id=context["user_id"],
        tenant_id=context["tenant_id"],
        action="prompt_submission",
        resource="governance_api",
        metadata={"prompt_length": len(prompt_request.prompt)},
    )

    try:
        # Get coordinator and process
        detection_coordinator = await get_coordinator()
        decision = await detection_coordinator.process_request(
            request_id=request_id,
            prompt=prompt_request.prompt,
            context=context,
        )

        # Handle enforcement decision
        if decision.action == EnforcementAction.BLOCK:
            # Create audit entry
            audit = await get_audit_agent()
            audit.create_audit_entry(
                request_id=request_id,
                prompt=prompt_request.prompt,
                user_id=context["user_id"],
                tenant_id=context["tenant_id"],
                decision=decision,
                source_ip=context["source_ip"],
                user_agent=context["user_agent"],
            )
            
            raise PolicyViolationError(
                policy_id="ENFORCEMENT",
                policy_name="Multi-Agent Detection",
                violation_reason=decision.primary_reason,
                enforcement_action=decision.action.value,
            )

        # For allowed/sanitized requests, simulate AI processing
        # In production, this would forward to the actual AI platform
        ai_response = await _simulate_ai_response(
            prompt_request.prompt,
            decision,
        )

        # Output monitoring (if enabled)
        if settings.enable_output_monitoring and ai_response:
            monitor = await get_output_monitor()
            output_eval = await monitor.evaluate_output(
                request_id=request_id,
                output=ai_response,
                context=context,
            )
            
            if output_eval.kill_switch_triggered:
                raise OutputBlockedError(
                    reason="Kill switch triggered on output",
                    detected_violations=output_eval.policy_violations,
                )
            
            # Use filtered output if available
            if output_eval.filtered_output:
                ai_response = output_eval.filtered_output

        elapsed_ms = (time.perf_counter() - start_time) * 1000

        return PromptResponse(
            request_id=request_id,
            status=RequestStatus.COMPLETED if decision.action == EnforcementAction.ALLOW else RequestStatus.SANITIZED,
            response=ai_response,
            enforcement_decision=decision,
            output_filtered=decision.action == EnforcementAction.SANITIZE,
            processing_time_ms=elapsed_ms,
            timestamp=datetime.utcnow(),
        )

    except PolicyViolationError:
        raise
    except OutputBlockedError:
        raise
    except Exception as e:
        logger.error(
            "Governance processing failed",
            request_id=request_id,
            error=str(e),
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Governance processing failed: {str(e)}",
        )


@router.post("/analyze")
async def analyze_prompt(
    prompt_request: PromptRequest,
    request: Request,
    x_user_id: str = Header(None, alias="X-User-ID"),
    x_tenant_id: str = Header(None, alias="X-Tenant-ID"),
    x_user_roles: str = Header(None, alias="X-User-Roles"),
) -> Dict[str, Any]:
    """
    Analyze a prompt without processing - returns detailed detection results.
    
    Useful for:
    - Testing policy configurations
    - Security analysis without execution
    - Debugging detection issues
    """
    request_id = generate_request_id()
    
    context = {
        "user_id": x_user_id or "anonymous",
        "tenant_id": x_tenant_id or "default",
        "roles": x_user_roles.split(",") if x_user_roles else ["tier2_user"],
    }

    detection_coordinator = await get_coordinator()
    decision = await detection_coordinator.process_request(
        request_id=request_id,
        prompt=prompt_request.prompt,
        context=context,
    )

    # Generate detailed explanation
    audit = await get_audit_agent()
    explanation = audit.generate_explanation(decision, detail_level="detailed")

    return {
        "request_id": request_id,
        "analysis": explanation,
        "decision_summary": {
            "action": decision.action.value,
            "threat_level": decision.threat_level.value,
            "triggered_layers": [l.value for l in decision.triggered_layers],
            "processing_time_ms": decision.total_processing_time_ms,
        },
    }


@router.get("/decision/{request_id}")
async def get_decision(request_id: str) -> Dict[str, Any]:
    """
    Retrieve the enforcement decision for a previous request.
    
    Used for audit purposes and debugging.
    """
    # In production, this would query the audit log database
    return {
        "request_id": request_id,
        "message": "Decision lookup requires audit database integration",
        "status": "not_implemented",
    }


async def _simulate_ai_response(prompt: str, decision: EnforcementDecision) -> str:
    """
    Simulate AI response - in production, this forwards to the actual AI platform.
    """
    # This is a placeholder - in production, this would:
    # 1. Forward the (possibly sanitized) prompt to the enterprise AI platform
    # 2. Wait for the response
    # 3. Return the response for output monitoring
    
    if decision.action == EnforcementAction.SANITIZE:
        return f"[Response generated from sanitized prompt - Request ID: {decision.request_id}]"
    
    return f"[AI Response Placeholder - Request ID: {decision.request_id}] Your prompt has been processed successfully."
