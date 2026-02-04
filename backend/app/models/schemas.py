"""
PROMETHEUS v2.0 - Data Models
Pydantic models for requests, responses, and internal data structures.
"""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from pydantic import BaseModel, Field, field_validator


# =============================================================================
# Enums
# =============================================================================


class ThreatLevel(str, Enum):
    """Security threat severity levels."""
    
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EnforcementAction(str, Enum):
    """Policy enforcement actions."""
    
    ALLOW = "allow"
    SANITIZE = "sanitize"
    BLOCK = "block"
    ESCALATE = "escalate"


class DetectionLayer(str, Enum):
    """Detection pipeline layers."""
    
    STATIC_ANALYSIS = "static_analysis"
    SEMANTIC_RISK = "semantic_risk"
    POLICY_ENFORCEMENT = "policy_enforcement"
    LLM_ESCALATION = "llm_escalation"
    OUTPUT_MONITORING = "output_monitoring"


class UserRole(str, Enum):
    """User role classifications."""
    
    OEM_ADMIN = "oem_admin"
    OEM_USER = "oem_user"
    TIER1_ADMIN = "tier1_admin"
    TIER1_USER = "tier1_user"
    TIER2_ADMIN = "tier2_admin"
    TIER2_USER = "tier2_user"
    AUDITOR = "auditor"


class DataClassification(str, Enum):
    """Data sensitivity classifications."""
    
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"
    TOP_SECRET = "top_secret"


class RequestStatus(str, Enum):
    """Request processing status."""
    
    PENDING = "pending"
    PROCESSING = "processing"
    ALLOWED = "allowed"
    SANITIZED = "sanitized"
    BLOCKED = "blocked"
    ESCALATED = "escalated"
    COMPLETED = "completed"
    FAILED = "failed"


# =============================================================================
# Base Models
# =============================================================================


class TimestampMixin(BaseModel):
    """Mixin for timestamp fields."""
    
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: Optional[datetime] = None


class AuditableMixin(BaseModel):
    """Mixin for audit fields."""
    
    created_by: Optional[str] = None
    modified_by: Optional[str] = None


# =============================================================================
# Request Models
# =============================================================================


class PromptRequest(BaseModel):
    """Incoming prompt request from user/supplier."""
    
    prompt: str = Field(..., min_length=1, max_length=100000)
    context: Optional[str] = Field(None, max_length=500000)
    documents: Optional[List[str]] = Field(default_factory=list)
    conversation_id: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = Field(default_factory=dict)

    @field_validator("prompt")
    @classmethod
    def validate_prompt_not_empty(cls, v: str) -> str:
        """Ensure prompt is not just whitespace."""
        if not v.strip():
            raise ValueError("Prompt cannot be empty or whitespace only")
        return v


class DocumentInput(BaseModel):
    """Document attached to a request."""
    
    filename: str
    content_type: str
    content: str  # Base64 encoded or text
    size_bytes: int
    checksum: Optional[str] = None


# =============================================================================
# Detection Models
# =============================================================================


class DetectionResult(BaseModel):
    """Result from a detection layer."""
    
    layer: DetectionLayer
    triggered: bool
    threat_level: ThreatLevel
    confidence: float = Field(ge=0.0, le=1.0)
    matched_patterns: List[str] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    processing_time_ms: float


class StaticAnalysisResult(DetectionResult):
    """Static analysis detection result."""
    
    layer: DetectionLayer = DetectionLayer.STATIC_ANALYSIS
    injection_patterns_found: List[str] = Field(default_factory=list)
    unicode_anomalies: List[str] = Field(default_factory=list)
    hidden_text_detected: bool = False
    document_threats: List[str] = Field(default_factory=list)


class SemanticRiskResult(DetectionResult):
    """Semantic risk scoring result."""
    
    layer: DetectionLayer = DetectionLayer.SEMANTIC_RISK
    risk_score: float = Field(ge=0.0, le=1.0)
    intent_classification: str
    similar_malicious_patterns: List[Dict[str, Any]] = Field(default_factory=list)
    embedding_distance: Optional[float] = None


class PolicyCheckResult(DetectionResult):
    """Policy enforcement check result."""
    
    layer: DetectionLayer = DetectionLayer.POLICY_ENFORCEMENT
    violated_policies: List[str] = Field(default_factory=list)
    applicable_policies: List[str] = Field(default_factory=list)
    user_role: Optional[UserRole] = None
    data_classification: Optional[DataClassification] = None
    enforcement_action: EnforcementAction


# =============================================================================
# Enforcement Models
# =============================================================================


class EnforcementDecision(BaseModel):
    """Final enforcement decision for a request."""
    
    request_id: str
    action: EnforcementAction
    threat_level: ThreatLevel
    primary_reason: str
    triggered_layers: List[DetectionLayer]
    violated_policies: List[str] = Field(default_factory=list)
    detection_results: List[DetectionResult] = Field(default_factory=list)
    sanitized_content: Optional[str] = None
    explanation: str
    total_processing_time_ms: float
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class OutputEvaluation(BaseModel):
    """Output monitoring evaluation result."""
    
    request_id: str
    output_hash: str
    contains_sensitive_data: bool
    policy_violations: List[str] = Field(default_factory=list)
    kill_switch_triggered: bool
    filtered_output: Optional[str] = None
    explanation: str


# =============================================================================
# Response Models
# =============================================================================


class PromptResponse(BaseModel):
    """Response to a prompt request."""
    
    request_id: str
    status: RequestStatus
    response: Optional[str] = None
    enforcement_decision: Optional[EnforcementDecision] = None
    output_filtered: bool = False
    processing_time_ms: float
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class ErrorResponse(BaseModel):
    """Standardized error response."""
    
    error: str
    message: str
    details: Optional[Dict[str, Any]] = None
    request_id: Optional[str] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class HealthResponse(BaseModel):
    """Health check response."""
    
    status: str
    version: str
    timestamp: datetime
    components: Dict[str, str]


# =============================================================================
# Audit Models
# =============================================================================


class AuditLogEntry(BaseModel):
    """Audit log entry for compliance."""
    
    id: UUID = Field(default_factory=uuid4)
    request_id: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    user_id: str
    tenant_id: str
    action: str
    resource: str
    prompt_hash: str
    enforcement_action: EnforcementAction
    threat_level: ThreatLevel
    triggered_policies: List[str]
    detection_layers_triggered: List[DetectionLayer]
    processing_time_ms: float
    source_ip: Optional[str] = None
    user_agent: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


# =============================================================================
# User & Tenant Models
# =============================================================================


class TenantInfo(BaseModel):
    """Tenant (supplier) information."""
    
    tenant_id: str
    name: str
    tier: str  # OEM, Tier1, Tier2
    parent_tenant_id: Optional[str] = None
    active_policies: List[str] = Field(default_factory=list)
    data_classification_access: List[DataClassification] = Field(default_factory=list)


class UserInfo(BaseModel):
    """User information with roles."""
    
    user_id: str
    username: str
    email: str
    tenant_id: str
    roles: List[UserRole]
    permissions: List[str] = Field(default_factory=list)
    active: bool = True


# =============================================================================
# Dashboard Models
# =============================================================================


class DashboardMetrics(BaseModel):
    """Real-time dashboard metrics."""
    
    total_requests: int
    requests_allowed: int
    requests_blocked: int
    requests_sanitized: int
    active_threats: int
    policy_violations_24h: int
    average_processing_time_ms: float
    top_threat_types: List[Dict[str, Any]]
    requests_by_tenant: Dict[str, int]
    timestamp: datetime = Field(default_factory=datetime.utcnow)
