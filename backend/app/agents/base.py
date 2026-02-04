"""
PROMETHEUS v2.0 - Base Agent
Abstract base class for all detection and enforcement agents.
"""

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict, Generic, Optional, TypeVar
import time

from app.core.logging import get_logger
from app.models.schemas import DetectionResult, ThreatLevel


# Type variable for agent input/output
T = TypeVar("T")
R = TypeVar("R", bound=DetectionResult)


class BaseAgent(ABC, Generic[T, R]):
    """
    Abstract base agent implementing the core agent protocol.
    
    All PROMETHEUS agents inherit from this class to ensure:
    - Consistent interface
    - Proper logging
    - Performance tracking
    - Error handling
    """

    def __init__(self, agent_name: str) -> None:
        """Initialize the base agent."""
        self.agent_name = agent_name
        self.logger = get_logger(f"prometheus.agent.{agent_name}")
        self._initialized = False

    async def initialize(self) -> None:
        """Initialize agent resources. Override in subclass if needed."""
        self._initialized = True
        self.logger.info(f"Agent {self.agent_name} initialized")

    async def shutdown(self) -> None:
        """Cleanup agent resources. Override in subclass if needed."""
        self._initialized = False
        self.logger.info(f"Agent {self.agent_name} shutdown")

    @property
    def is_initialized(self) -> bool:
        """Check if agent is initialized."""
        return self._initialized

    @abstractmethod
    async def analyze(self, input_data: T, context: Dict[str, Any]) -> R:
        """
        Perform the agent's primary analysis.
        
        Args:
            input_data: The data to analyze (prompt, document, etc.)
            context: Additional context (user, tenant, policies, etc.)
            
        Returns:
            Detection result with findings
        """
        pass

    async def execute(self, input_data: T, context: Dict[str, Any]) -> R:
        """
        Execute agent analysis with timing and error handling.
        
        This method wraps analyze() with:
        - Performance timing
        - Error handling
        - Logging
        """
        start_time = time.perf_counter()
        
        self.logger.debug(
            f"Agent {self.agent_name} starting analysis",
            context_keys=list(context.keys()),
        )
        
        try:
            result = await self.analyze(input_data, context)
            
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            result.processing_time_ms = elapsed_ms
            
            self.logger.info(
                f"Agent {self.agent_name} completed",
                triggered=result.triggered,
                threat_level=result.threat_level.value,
                processing_time_ms=elapsed_ms,
            )
            
            return result
            
        except Exception as e:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            self.logger.error(
                f"Agent {self.agent_name} failed",
                error=str(e),
                processing_time_ms=elapsed_ms,
            )
            raise

    def create_empty_result(
        self,
        threat_level: ThreatLevel = ThreatLevel.NONE,
        triggered: bool = False,
    ) -> Dict[str, Any]:
        """Create a base result dictionary."""
        return {
            "triggered": triggered,
            "threat_level": threat_level,
            "confidence": 0.0,
            "matched_patterns": [],
            "recommendations": [],
            "metadata": {},
            "processing_time_ms": 0.0,
        }


class AgentContext:
    """Context object passed between agents in the pipeline."""

    def __init__(
        self,
        request_id: str,
        user_id: str,
        tenant_id: str,
        roles: list[str],
        data_classification: Optional[str] = None,
    ) -> None:
        self.request_id = request_id
        self.user_id = user_id
        self.tenant_id = tenant_id
        self.roles = roles
        self.data_classification = data_classification
        self.metadata: Dict[str, Any] = {}
        self.detection_results: list[DetectionResult] = []
        self.timestamp = datetime.utcnow()

    def add_detection_result(self, result: DetectionResult) -> None:
        """Add a detection result to the context."""
        self.detection_results.append(result)

    def get_max_threat_level(self) -> ThreatLevel:
        """Get the highest threat level from all detection results."""
        if not self.detection_results:
            return ThreatLevel.NONE
        
        threat_order = [
            ThreatLevel.NONE,
            ThreatLevel.LOW,
            ThreatLevel.MEDIUM,
            ThreatLevel.HIGH,
            ThreatLevel.CRITICAL,
        ]
        
        max_level = ThreatLevel.NONE
        for result in self.detection_results:
            if threat_order.index(result.threat_level) > threat_order.index(max_level):
                max_level = result.threat_level
        
        return max_level

    def to_dict(self) -> Dict[str, Any]:
        """Convert context to dictionary."""
        return {
            "request_id": self.request_id,
            "user_id": self.user_id,
            "tenant_id": self.tenant_id,
            "roles": self.roles,
            "data_classification": self.data_classification,
            "metadata": self.metadata,
        }
