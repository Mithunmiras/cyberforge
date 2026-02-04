"""
PROMETHEUS v2.0 - Database Models
SQLAlchemy ORM models for PostgreSQL persistence.
"""

from datetime import datetime
from typing import List, Optional
from uuid import uuid4

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import ARRAY, UUID
from sqlalchemy.orm import DeclarativeBase, relationship


class Base(DeclarativeBase):
    """Base class for all ORM models."""
    pass


class TimestampMixin:
    """Mixin for automatic timestamps."""
    
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class Tenant(Base, TimestampMixin):
    """Tenant/Supplier organization."""
    
    __tablename__ = "tenants"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid4)
    name = Column(String(255), nullable=False)
    slug = Column(String(100), unique=True, nullable=False)
    tier = Column(String(50), nullable=False)  # OEM, Tier1, Tier2
    parent_id = Column(UUID(as_uuid=True), ForeignKey("tenants.id"), nullable=True)
    
    # Configuration
    active = Column(Boolean, default=True, nullable=False)
    settings = Column(JSON, default=dict)
    allowed_data_classifications = Column(ARRAY(String), default=list)
    
    # Relationships
    users = relationship("User", back_populates="tenant")
    parent = relationship("Tenant", remote_side=[id], backref="children")
    
    __table_args__ = (
        Index("ix_tenants_tier", "tier"),
        Index("ix_tenants_active", "active"),
    )


class User(Base, TimestampMixin):
    """User account."""
    
    __tablename__ = "users"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id = Column(UUID(as_uuid=True), ForeignKey("tenants.id"), nullable=False)
    
    # Identity
    username = Column(String(100), nullable=False)
    email = Column(String(255), nullable=False)
    password_hash = Column(String(255), nullable=False)
    
    # Profile
    full_name = Column(String(255))
    department = Column(String(100))
    
    # Access control
    roles = Column(ARRAY(String), default=list)
    permissions = Column(ARRAY(String), default=list)
    active = Column(Boolean, default=True, nullable=False)
    
    # Security
    last_login = Column(DateTime)
    failed_login_attempts = Column(Integer, default=0)
    locked_until = Column(DateTime)
    
    # Relationships
    tenant = relationship("Tenant", back_populates="users")
    api_keys = relationship("APIKey", back_populates="user")
    
    __table_args__ = (
        UniqueConstraint("tenant_id", "username", name="uq_tenant_username"),
        UniqueConstraint("tenant_id", "email", name="uq_tenant_email"),
        Index("ix_users_email", "email"),
    )


class APIKey(Base, TimestampMixin):
    """API key for programmatic access."""
    
    __tablename__ = "api_keys"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    
    name = Column(String(100), nullable=False)
    key_hash = Column(String(255), nullable=False, unique=True)
    key_prefix = Column(String(20), nullable=False)  # For identification
    
    # Permissions
    scopes = Column(ARRAY(String), default=list)
    rate_limit = Column(Integer, default=100)
    
    # Status
    active = Column(Boolean, default=True, nullable=False)
    expires_at = Column(DateTime)
    last_used_at = Column(DateTime)
    
    # Relationships
    user = relationship("User", back_populates="api_keys")
    
    __table_args__ = (
        Index("ix_api_keys_key_hash", "key_hash"),
    )


class Policy(Base, TimestampMixin):
    """OEM-defined governance policy."""
    
    __tablename__ = "policies"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id = Column(UUID(as_uuid=True), ForeignKey("tenants.id"), nullable=False)
    
    # Identity
    name = Column(String(255), nullable=False)
    slug = Column(String(100), nullable=False)
    version = Column(String(20), nullable=False)
    description = Column(Text)
    
    # Policy definition
    policy_type = Column(String(50), nullable=False)
    rules = Column(JSON, nullable=False)
    conditions = Column(JSON, default=dict)
    
    # Enforcement
    enforcement_action = Column(String(50), nullable=False)
    priority = Column(Integer, default=100)
    
    # Scope
    applies_to_tiers = Column(ARRAY(String), default=list)
    applies_to_roles = Column(ARRAY(String), default=list)
    data_classifications = Column(ARRAY(String), default=list)
    
    # Status
    active = Column(Boolean, default=True, nullable=False)
    effective_from = Column(DateTime)
    effective_until = Column(DateTime)
    
    __table_args__ = (
        UniqueConstraint("tenant_id", "slug", "version", name="uq_policy_version"),
        Index("ix_policies_type", "policy_type"),
        Index("ix_policies_active", "active"),
    )


class AuditLog(Base):
    """Immutable audit log entry."""
    
    __tablename__ = "audit_logs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid4)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    
    # Request identification
    request_id = Column(String(100), nullable=False, index=True)
    correlation_id = Column(String(100), index=True)
    
    # Actor
    user_id = Column(UUID(as_uuid=True), nullable=False)
    tenant_id = Column(UUID(as_uuid=True), nullable=False)
    
    # Request details
    action = Column(String(100), nullable=False)
    resource = Column(String(255))
    prompt_hash = Column(String(64), nullable=False)
    
    # Enforcement
    enforcement_action = Column(String(50), nullable=False)
    threat_level = Column(String(20))
    risk_score = Column(Float)
    
    # Detection details
    triggered_layers = Column(ARRAY(String), default=list)
    triggered_policies = Column(ARRAY(String), default=list)
    
    # Performance
    processing_time_ms = Column(Float)
    
    # Context
    source_ip = Column(String(45))
    user_agent = Column(String(500))
    metadata = Column(JSON, default=dict)
    
    __table_args__ = (
        Index("ix_audit_logs_timestamp", "timestamp"),
        Index("ix_audit_logs_user_tenant", "user_id", "tenant_id"),
        Index("ix_audit_logs_enforcement", "enforcement_action"),
    )


class SecurityEvent(Base):
    """Security incident/event log."""
    
    __tablename__ = "security_events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid4)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    
    # Event details
    event_type = Column(String(100), nullable=False)
    severity = Column(String(20), nullable=False)
    description = Column(Text, nullable=False)
    
    # Context
    request_id = Column(String(100))
    user_id = Column(UUID(as_uuid=True))
    tenant_id = Column(UUID(as_uuid=True))
    source_ip = Column(String(45))
    
    # Technical details
    detection_layer = Column(String(50))
    threat_indicators = Column(ARRAY(String), default=list)
    raw_data = Column(JSON, default=dict)
    
    # Response
    response_action = Column(String(50))
    resolved = Column(Boolean, default=False)
    resolved_at = Column(DateTime)
    resolved_by = Column(UUID(as_uuid=True))
    resolution_notes = Column(Text)
    
    __table_args__ = (
        Index("ix_security_events_timestamp", "timestamp"),
        Index("ix_security_events_type", "event_type"),
        Index("ix_security_events_severity", "severity"),
    )


class DetectionPattern(Base, TimestampMixin):
    """Known malicious patterns for static detection."""
    
    __tablename__ = "detection_patterns"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid4)
    
    # Pattern definition
    name = Column(String(255), nullable=False)
    pattern_type = Column(String(50), nullable=False)
    pattern = Column(Text, nullable=False)
    is_regex = Column(Boolean, default=True)
    
    # Classification
    threat_level = Column(String(20), nullable=False)
    category = Column(String(100))
    description = Column(Text)
    
    # Effectiveness
    active = Column(Boolean, default=True, nullable=False)
    false_positive_rate = Column(Float, default=0.0)
    last_matched_at = Column(DateTime)
    match_count = Column(Integer, default=0)
    
    __table_args__ = (
        Index("ix_detection_patterns_type", "pattern_type"),
        Index("ix_detection_patterns_active", "active"),
    )


class MaliciousEmbedding(Base, TimestampMixin):
    """Pre-computed embeddings for malicious intent patterns."""
    
    __tablename__ = "malicious_embeddings"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid4)
    
    # Pattern details
    name = Column(String(255), nullable=False)
    category = Column(String(100), nullable=False)
    original_text = Column(Text, nullable=False)
    
    # Embedding
    embedding = Column(ARRAY(Float), nullable=False)
    embedding_model = Column(String(100), nullable=False)
    
    # Metadata
    threat_level = Column(String(20), nullable=False)
    confidence_threshold = Column(Float, default=0.8)
    active = Column(Boolean, default=True, nullable=False)
    
    __table_args__ = (
        Index("ix_malicious_embeddings_category", "category"),
    )
