"""
PROMETHEUS v2.0 - Custom Exceptions
Hierarchical exception classes for precise error handling and API responses.
"""

from typing import Any, Dict, Optional


class PrometheusException(Exception):
    """Base exception for all PROMETHEUS errors."""

    def __init__(
        self,
        message: str,
        error_code: str = "PROMETHEUS_ERROR",
        status_code: int = 500,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.error_code = error_code
        self.status_code = status_code
        self.details = details or {}

    def to_dict(self) -> Dict[str, Any]:
        """Convert exception to dictionary for API response."""
        return {
            "error": self.error_code,
            "message": self.message,
            "details": self.details,
        }


# =============================================================================
# Authentication & Authorization Exceptions
# =============================================================================


class AuthenticationError(PrometheusException):
    """Authentication failure."""

    def __init__(
        self,
        message: str = "Authentication failed",
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            message=message,
            error_code="AUTH_FAILED",
            status_code=401,
            details=details,
        )


class AuthorizationError(PrometheusException):
    """Authorization/permission failure."""

    def __init__(
        self,
        message: str = "Insufficient permissions",
        required_permission: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        details = details or {}
        if required_permission:
            details["required_permission"] = required_permission
        super().__init__(
            message=message,
            error_code="AUTH_FORBIDDEN",
            status_code=403,
            details=details,
        )


class TokenExpiredError(AuthenticationError):
    """JWT token has expired."""

    def __init__(self) -> None:
        super().__init__(
            message="Token has expired",
            details={"reason": "token_expired"},
        )


class InvalidTokenError(AuthenticationError):
    """JWT token is invalid."""

    def __init__(self, reason: str = "invalid_signature") -> None:
        super().__init__(
            message="Invalid token",
            details={"reason": reason},
        )


# =============================================================================
# Policy Exceptions
# =============================================================================


class PolicyViolationError(PrometheusException):
    """Request violates an OEM policy."""

    def __init__(
        self,
        policy_id: str,
        policy_name: str,
        violation_reason: str,
        enforcement_action: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        details = details or {}
        details.update({
            "policy_id": policy_id,
            "policy_name": policy_name,
            "violation_reason": violation_reason,
            "enforcement_action": enforcement_action,
        })
        super().__init__(
            message=f"Policy violation: {violation_reason}",
            error_code="POLICY_VIOLATION",
            status_code=403,
            details=details,
        )


class PolicyNotFoundError(PrometheusException):
    """Referenced policy does not exist."""

    def __init__(self, policy_id: str) -> None:
        super().__init__(
            message=f"Policy not found: {policy_id}",
            error_code="POLICY_NOT_FOUND",
            status_code=404,
            details={"policy_id": policy_id},
        )


class PolicySyncError(PrometheusException):
    """Failed to synchronize policies."""

    def __init__(self, message: str, source: str) -> None:
        super().__init__(
            message=message,
            error_code="POLICY_SYNC_ERROR",
            status_code=503,
            details={"source": source},
        )


# =============================================================================
# Detection & Security Exceptions
# =============================================================================


class SecurityThreatDetected(PrometheusException):
    """Security threat detected in request."""

    def __init__(
        self,
        threat_type: str,
        threat_level: str,
        detection_layer: str,
        confidence: float,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        details = details or {}
        details.update({
            "threat_type": threat_type,
            "threat_level": threat_level,
            "detection_layer": detection_layer,
            "confidence": confidence,
        })
        super().__init__(
            message=f"Security threat detected: {threat_type}",
            error_code="SECURITY_THREAT",
            status_code=403,
            details=details,
        )


class PromptInjectionDetected(SecurityThreatDetected):
    """Prompt injection attack detected."""

    def __init__(
        self,
        injection_type: str,
        confidence: float,
        matched_pattern: Optional[str] = None,
    ) -> None:
        super().__init__(
            threat_type="prompt_injection",
            threat_level="high",
            detection_layer="static_analysis",
            confidence=confidence,
            details={
                "injection_type": injection_type,
                "matched_pattern": matched_pattern,
            },
        )


class DataExfiltrationAttempt(SecurityThreatDetected):
    """Data exfiltration attempt detected."""

    def __init__(
        self,
        data_classification: str,
        confidence: float,
    ) -> None:
        super().__init__(
            threat_type="data_exfiltration",
            threat_level="critical",
            detection_layer="semantic_analysis",
            confidence=confidence,
            details={"data_classification": data_classification},
        )


class MaliciousDocumentDetected(SecurityThreatDetected):
    """Malicious document injection detected."""

    def __init__(
        self,
        document_type: str,
        threat_indicators: list[str],
    ) -> None:
        super().__init__(
            threat_type="malicious_document",
            threat_level="high",
            detection_layer="document_analysis",
            confidence=0.9,
            details={
                "document_type": document_type,
                "threat_indicators": threat_indicators,
            },
        )


# =============================================================================
# Rate Limiting & Quota Exceptions
# =============================================================================


class RateLimitExceeded(PrometheusException):
    """Rate limit exceeded."""

    def __init__(
        self,
        limit: int,
        window_seconds: int,
        retry_after: int,
    ) -> None:
        super().__init__(
            message="Rate limit exceeded",
            error_code="RATE_LIMIT_EXCEEDED",
            status_code=429,
            details={
                "limit": limit,
                "window_seconds": window_seconds,
                "retry_after": retry_after,
            },
        )


class QuotaExceeded(PrometheusException):
    """Usage quota exceeded."""

    def __init__(
        self,
        quota_type: str,
        limit: int,
        current_usage: int,
    ) -> None:
        super().__init__(
            message=f"{quota_type} quota exceeded",
            error_code="QUOTA_EXCEEDED",
            status_code=429,
            details={
                "quota_type": quota_type,
                "limit": limit,
                "current_usage": current_usage,
            },
        )


# =============================================================================
# Validation Exceptions
# =============================================================================


class ValidationError(PrometheusException):
    """Request validation failed."""

    def __init__(
        self,
        message: str,
        field: Optional[str] = None,
        errors: Optional[list[Dict[str, Any]]] = None,
    ) -> None:
        details = {}
        if field:
            details["field"] = field
        if errors:
            details["validation_errors"] = errors
        super().__init__(
            message=message,
            error_code="VALIDATION_ERROR",
            status_code=422,
            details=details,
        )


class InvalidPromptError(ValidationError):
    """Invalid prompt format or content."""

    def __init__(self, reason: str) -> None:
        super().__init__(
            message=f"Invalid prompt: {reason}",
            field="prompt",
        )


# =============================================================================
# External Service Exceptions
# =============================================================================


class ExternalServiceError(PrometheusException):
    """External service failure."""

    def __init__(
        self,
        service_name: str,
        message: str,
        original_error: Optional[str] = None,
    ) -> None:
        super().__init__(
            message=f"{service_name} error: {message}",
            error_code="EXTERNAL_SERVICE_ERROR",
            status_code=503,
            details={
                "service": service_name,
                "original_error": original_error,
            },
        )


class LLMServiceError(ExternalServiceError):
    """LLM service failure."""

    def __init__(self, message: str, original_error: Optional[str] = None) -> None:
        super().__init__(
            service_name="LLM",
            message=message,
            original_error=original_error,
        )


class EmbeddingServiceError(ExternalServiceError):
    """Embedding service failure."""

    def __init__(self, message: str, original_error: Optional[str] = None) -> None:
        super().__init__(
            service_name="Embedding",
            message=message,
            original_error=original_error,
        )


# =============================================================================
# Kill Switch Exception
# =============================================================================


class OutputBlockedError(PrometheusException):
    """Output blocked by kill switch."""

    def __init__(
        self,
        reason: str,
        detected_violations: list[str],
    ) -> None:
        super().__init__(
            message="Response blocked due to policy violation",
            error_code="OUTPUT_BLOCKED",
            status_code=403,
            details={
                "reason": reason,
                "violations": detected_violations,
                "kill_switch_triggered": True,
            },
        )
