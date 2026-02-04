"""
PROMETHEUS v2.0 - Structured Logging
Enterprise-grade logging with structured output, correlation IDs, and audit trails.
"""

import logging
import sys
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import structlog
from structlog.types import EventDict, Processor

from app.core.config import settings


def add_timestamp(
    logger: logging.Logger, method_name: str, event_dict: EventDict
) -> EventDict:
    """Add ISO timestamp to log events."""
    event_dict["timestamp"] = datetime.now(timezone.utc).isoformat()
    return event_dict


def add_service_info(
    logger: logging.Logger, method_name: str, event_dict: EventDict
) -> EventDict:
    """Add service metadata to log events."""
    event_dict["service"] = settings.app_name
    event_dict["environment"] = settings.app_env
    return event_dict


def add_log_level(
    logger: logging.Logger, method_name: str, event_dict: EventDict
) -> EventDict:
    """Add numeric log level for filtering."""
    level_map = {
        "debug": 10,
        "info": 20,
        "warning": 30,
        "error": 40,
        "critical": 50,
    }
    event_dict["level_number"] = level_map.get(method_name, 20)
    return event_dict


def setup_logging() -> None:
    """Configure structured logging for the application."""
    
    # Shared processors for all loggers
    shared_processors: list[Processor] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.PositionalArgumentsFormatter(),
        add_timestamp,
        add_service_info,
        add_log_level,
        structlog.processors.StackInfoRenderer(),
        structlog.processors.UnicodeDecoder(),
    ]

    # Configure structlog
    if settings.debug:
        # Development: Pretty console output
        processors = shared_processors + [
            structlog.dev.ConsoleRenderer(colors=True)
        ]
    else:
        # Production: JSON output
        processors = shared_processors + [
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ]

    structlog.configure(
        processors=processors,
        wrapper_class=structlog.stdlib.BoundLogger,
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )

    # Configure standard library logging
    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=getattr(logging, settings.log_level),
    )

    # Suppress noisy loggers
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)


def get_logger(name: str) -> structlog.stdlib.BoundLogger:
    """Get a configured logger instance."""
    return structlog.get_logger(name)


class AuditLogger:
    """Specialized logger for audit trail events."""

    def __init__(self) -> None:
        self.logger = get_logger("prometheus.audit")

    def log_request(
        self,
        request_id: str,
        user_id: str,
        tenant_id: str,
        action: str,
        resource: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Log an incoming request for audit."""
        self.logger.info(
            "audit_request",
            request_id=request_id,
            user_id=user_id,
            tenant_id=tenant_id,
            action=action,
            resource=resource,
            metadata=metadata or {},
            audit_type="request",
        )

    def log_decision(
        self,
        request_id: str,
        decision: str,
        triggered_rules: list[str],
        risk_score: float,
        enforcement_action: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Log an enforcement decision for audit."""
        self.logger.info(
            "audit_decision",
            request_id=request_id,
            decision=decision,
            triggered_rules=triggered_rules,
            risk_score=risk_score,
            enforcement_action=enforcement_action,
            metadata=metadata or {},
            audit_type="decision",
        )

    def log_response(
        self,
        request_id: str,
        status: str,
        output_filtered: bool,
        processing_time_ms: float,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Log response delivery for audit."""
        self.logger.info(
            "audit_response",
            request_id=request_id,
            status=status,
            output_filtered=output_filtered,
            processing_time_ms=processing_time_ms,
            metadata=metadata or {},
            audit_type="response",
        )

    def log_security_event(
        self,
        event_type: str,
        severity: str,
        description: str,
        source_ip: Optional[str] = None,
        user_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Log security-related events."""
        log_method = getattr(self.logger, severity.lower(), self.logger.warning)
        log_method(
            "security_event",
            event_type=event_type,
            severity=severity,
            description=description,
            source_ip=source_ip,
            user_id=user_id,
            metadata=metadata or {},
            audit_type="security",
        )


# Global audit logger instance
audit_logger = AuditLogger()
