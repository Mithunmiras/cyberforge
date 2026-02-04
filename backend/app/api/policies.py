"""
PROMETHEUS v2.0 - Policy Management API
Endpoints for OEM policy definition and management.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.core.logging import get_logger
from app.models.schemas import EnforcementAction

router = APIRouter(prefix="/api/v1/policies", tags=["Policy Management"])
logger = get_logger("prometheus.api.policies")


# =============================================================================
# Request/Response Models
# =============================================================================


class PolicyConditions(BaseModel):
    """Policy conditions definition."""
    
    forbidden_keywords: Optional[List[str]] = None
    forbidden_patterns: Optional[List[str]] = None
    allowed_roles: Optional[List[str]] = None
    allowed_tiers: Optional[List[str]] = None
    required_classification_access: Optional[str] = None
    time_restrictions: Optional[Dict[str, Any]] = None


class PolicyCreate(BaseModel):
    """Request model for creating a policy."""
    
    name: str = Field(..., min_length=3, max_length=255)
    description: str = Field(None, max_length=2000)
    policy_type: str = Field(..., pattern="^(content|access|compliance|security)$")
    conditions: PolicyConditions
    enforcement_action: EnforcementAction
    priority: int = Field(default=100, ge=1, le=1000)
    applies_to_tiers: List[str] = Field(default_factory=lambda: ["OEM", "Tier1", "Tier2"])
    applies_to_roles: List[str] = Field(default_factory=list)
    data_classifications: List[str] = Field(default_factory=list)
    effective_from: Optional[datetime] = None
    effective_until: Optional[datetime] = None


class PolicyUpdate(BaseModel):
    """Request model for updating a policy."""
    
    name: Optional[str] = None
    description: Optional[str] = None
    conditions: Optional[PolicyConditions] = None
    enforcement_action: Optional[EnforcementAction] = None
    priority: Optional[int] = None
    active: Optional[bool] = None


class PolicyResponse(BaseModel):
    """Response model for policy data."""
    
    id: str
    name: str
    slug: str
    version: str
    description: Optional[str]
    policy_type: str
    conditions: Dict[str, Any]
    enforcement_action: str
    priority: int
    applies_to_tiers: List[str]
    applies_to_roles: List[str]
    data_classifications: List[str]
    active: bool
    effective_from: Optional[datetime]
    effective_until: Optional[datetime]
    created_at: datetime
    updated_at: Optional[datetime]


class PolicyListResponse(BaseModel):
    """Response model for policy list."""
    
    policies: List[PolicyResponse]
    total: int
    page: int
    page_size: int


# =============================================================================
# In-Memory Policy Store (for demo - use database in production)
# =============================================================================


_policies_store: Dict[str, Dict[str, Any]] = {}


def _generate_slug(name: str) -> str:
    """Generate URL-friendly slug from name."""
    import re
    slug = name.lower()
    slug = re.sub(r'[^a-z0-9]+', '-', slug)
    slug = slug.strip('-')
    return slug


# =============================================================================
# API Endpoints
# =============================================================================


@router.post(
    "",
    response_model=PolicyResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_policy(policy: PolicyCreate) -> PolicyResponse:
    """
    Create a new OEM governance policy.
    
    Policies define rules that are enforced across all AI interactions
    within the specified scope (tiers, roles, data classifications).
    """
    policy_id = str(uuid4())
    slug = _generate_slug(policy.name)
    version = "1.0.0"
    
    policy_data = {
        "id": policy_id,
        "name": policy.name,
        "slug": slug,
        "version": version,
        "description": policy.description,
        "policy_type": policy.policy_type,
        "conditions": policy.conditions.model_dump(exclude_none=True),
        "enforcement_action": policy.enforcement_action.value,
        "priority": policy.priority,
        "applies_to_tiers": policy.applies_to_tiers,
        "applies_to_roles": policy.applies_to_roles,
        "data_classifications": policy.data_classifications,
        "active": True,
        "effective_from": policy.effective_from,
        "effective_until": policy.effective_until,
        "created_at": datetime.utcnow(),
        "updated_at": None,
    }
    
    _policies_store[policy_id] = policy_data
    
    logger.info(f"Created policy: {policy.name} (ID: {policy_id})")
    
    return PolicyResponse(**policy_data)


@router.get("", response_model=PolicyListResponse)
async def list_policies(
    policy_type: Optional[str] = None,
    active: Optional[bool] = None,
    tier: Optional[str] = None,
    page: int = 1,
    page_size: int = 20,
) -> PolicyListResponse:
    """
    List all policies with optional filtering.
    
    Supports filtering by:
    - policy_type: content, access, compliance, security
    - active: true/false
    - tier: OEM, Tier1, Tier2
    """
    policies = list(_policies_store.values())
    
    # Apply filters
    if policy_type:
        policies = [p for p in policies if p["policy_type"] == policy_type]
    if active is not None:
        policies = [p for p in policies if p["active"] == active]
    if tier:
        policies = [p for p in policies if tier in p["applies_to_tiers"]]
    
    # Sort by priority
    policies.sort(key=lambda p: p["priority"])
    
    # Paginate
    total = len(policies)
    start = (page - 1) * page_size
    end = start + page_size
    paginated = policies[start:end]
    
    return PolicyListResponse(
        policies=[PolicyResponse(**p) for p in paginated],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/{policy_id}", response_model=PolicyResponse)
async def get_policy(policy_id: str) -> PolicyResponse:
    """Get a specific policy by ID."""
    if policy_id not in _policies_store:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Policy not found: {policy_id}",
        )
    
    return PolicyResponse(**_policies_store[policy_id])


@router.patch("/{policy_id}", response_model=PolicyResponse)
async def update_policy(policy_id: str, update: PolicyUpdate) -> PolicyResponse:
    """
    Update an existing policy.
    
    Creates a new version of the policy for audit purposes.
    """
    if policy_id not in _policies_store:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Policy not found: {policy_id}",
        )
    
    policy_data = _policies_store[policy_id]
    
    # Apply updates
    if update.name is not None:
        policy_data["name"] = update.name
    if update.description is not None:
        policy_data["description"] = update.description
    if update.conditions is not None:
        policy_data["conditions"] = update.conditions.model_dump(exclude_none=True)
    if update.enforcement_action is not None:
        policy_data["enforcement_action"] = update.enforcement_action.value
    if update.priority is not None:
        policy_data["priority"] = update.priority
    if update.active is not None:
        policy_data["active"] = update.active
    
    # Update version and timestamp
    current_version = policy_data["version"]
    parts = current_version.split(".")
    parts[-1] = str(int(parts[-1]) + 1)
    policy_data["version"] = ".".join(parts)
    policy_data["updated_at"] = datetime.utcnow()
    
    logger.info(f"Updated policy: {policy_id} to version {policy_data['version']}")
    
    return PolicyResponse(**policy_data)


@router.delete("/{policy_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_policy(policy_id: str) -> None:
    """
    Deactivate a policy (soft delete).
    
    Policies are not permanently deleted for audit purposes.
    """
    if policy_id not in _policies_store:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Policy not found: {policy_id}",
        )
    
    _policies_store[policy_id]["active"] = False
    _policies_store[policy_id]["updated_at"] = datetime.utcnow()
    
    logger.info(f"Deactivated policy: {policy_id}")


@router.post("/{policy_id}/activate", response_model=PolicyResponse)
async def activate_policy(policy_id: str) -> PolicyResponse:
    """Activate a deactivated policy."""
    if policy_id not in _policies_store:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Policy not found: {policy_id}",
        )
    
    _policies_store[policy_id]["active"] = True
    _policies_store[policy_id]["updated_at"] = datetime.utcnow()
    
    return PolicyResponse(**_policies_store[policy_id])


@router.post("/sync", status_code=status.HTTP_200_OK)
async def sync_policies() -> Dict[str, Any]:
    """
    Trigger policy synchronization across all enforcement nodes.
    
    In production, this would:
    1. Notify all PROMETHEUS nodes of policy updates
    2. Invalidate policy caches
    3. Return sync status from all nodes
    """
    return {
        "status": "sync_initiated",
        "message": "Policy synchronization triggered",
        "timestamp": datetime.utcnow().isoformat(),
        "nodes_notified": 1,  # In production, actual node count
    }
