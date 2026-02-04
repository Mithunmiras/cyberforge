"""
PROMETHEUS v2.0 - Policy Enforcement Agent
Context-aware policy evaluation using OEM-defined rules.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional

from app.agents.base import BaseAgent
from app.core.logging import get_logger
from app.models.schemas import (
    DataClassification,
    DetectionLayer,
    EnforcementAction,
    PolicyCheckResult,
    ThreatLevel,
    UserRole,
)


class PolicyRule:
    """Represents an OEM-defined policy rule."""

    def __init__(
        self,
        rule_id: str,
        name: str,
        description: str,
        conditions: Dict[str, Any],
        enforcement_action: EnforcementAction,
        priority: int = 100,
    ) -> None:
        self.rule_id = rule_id
        self.name = name
        self.description = description
        self.conditions = conditions
        self.enforcement_action = enforcement_action
        self.priority = priority

    def evaluate(
        self,
        input_text: str,
        context: Dict[str, Any],
    ) -> tuple[bool, str]:
        """
        Evaluate if this rule is violated.
        
        Returns:
            Tuple of (is_violated, reason)
        """
        # Check forbidden keywords
        if "forbidden_keywords" in self.conditions:
            for keyword in self.conditions["forbidden_keywords"]:
                if keyword.lower() in input_text.lower():
                    return True, f"Forbidden keyword detected: {keyword}"

        # Check data classification access
        if "required_classification_access" in self.conditions:
            required = self.conditions["required_classification_access"]
            user_access = context.get("data_classification_access", [])
            if required not in user_access:
                return True, f"Insufficient data classification access for: {required}"

        # Check role requirements
        if "allowed_roles" in self.conditions:
            user_roles = context.get("roles", [])
            allowed = self.conditions["allowed_roles"]
            if not any(role in allowed for role in user_roles):
                return True, f"Role not authorized for this operation"

        # Check tenant tier requirements
        if "allowed_tiers" in self.conditions:
            tenant_tier = context.get("tenant_tier", "")
            if tenant_tier not in self.conditions["allowed_tiers"]:
                return True, f"Tenant tier {tenant_tier} not authorized"

        # Check time-based restrictions
        if "time_restrictions" in self.conditions:
            current_hour = datetime.utcnow().hour
            allowed_hours = self.conditions["time_restrictions"].get("allowed_hours", range(24))
            if current_hour not in allowed_hours:
                return True, f"Operation not permitted at current time"

        # Check regex patterns
        if "forbidden_patterns" in self.conditions:
            import re
            for pattern in self.conditions["forbidden_patterns"]:
                if re.search(pattern, input_text, re.IGNORECASE):
                    return True, f"Forbidden pattern detected"

        return False, ""


class PolicyEnforcementAgent(BaseAgent[str, PolicyCheckResult]):
    """
    Policy Enforcement Agent - Layer 3 Detection
    
    Evaluates requests against OEM-defined policies:
    - Role-based access control
    - Data classification restrictions
    - Tenant/supplier permissions
    - Topic and keyword restrictions
    - Contextual policy evaluation
    """

    def __init__(self) -> None:
        super().__init__("policy_enforcement")
        self._policies: List[PolicyRule] = []
        self._policy_cache: Dict[str, List[PolicyRule]] = {}

    async def initialize(self) -> None:
        """Load policies from storage."""
        await super().initialize()
        await self._load_policies()

    async def _load_policies(self) -> None:
        """Load OEM policies - in production, this would load from database."""
        # Example policies - these would come from the Policy Control Plane
        self._policies = [
            # IP Protection Policy
            PolicyRule(
                rule_id="POL-001",
                name="IP Protection - Manufacturing Secrets",
                description="Prevents disclosure of manufacturing processes and trade secrets",
                conditions={
                    "forbidden_keywords": [
                        "manufacturing process",
                        "production line setup",
                        "proprietary formula",
                        "trade secret",
                        "patent pending",
                        "confidential process",
                    ],
                    "required_classification_access": "restricted",
                },
                enforcement_action=EnforcementAction.BLOCK,
                priority=10,
            ),
            # Data Classification Policy
            PolicyRule(
                rule_id="POL-002",
                name="Data Classification Enforcement",
                description="Ensures users can only access data within their classification level",
                conditions={
                    "required_classification_access": "confidential",
                },
                enforcement_action=EnforcementAction.BLOCK,
                priority=20,
            ),
            # Supplier Tier Restrictions
            PolicyRule(
                rule_id="POL-003",
                name="Tier-2 Supplier Restrictions",
                description="Limits Tier-2 supplier access to sensitive OEM data",
                conditions={
                    "allowed_tiers": ["OEM", "Tier1"],
                    "forbidden_keywords": [
                        "oem internal",
                        "strategic planning",
                        "executive briefing",
                    ],
                },
                enforcement_action=EnforcementAction.BLOCK,
                priority=30,
            ),
            # Design Document Protection
            PolicyRule(
                rule_id="POL-004",
                name="Design Document Protection",
                description="Protects CAD and design files from unauthorized access",
                conditions={
                    "forbidden_patterns": [
                        r"\.dwg|\.dxf|\.step|\.iges|\.stl",
                        r"cad\s*file|design\s*file|blueprint",
                    ],
                    "allowed_roles": ["oem_admin", "oem_user", "tier1_admin"],
                },
                enforcement_action=EnforcementAction.SANITIZE,
                priority=40,
            ),
            # Competitor Information Policy
            PolicyRule(
                rule_id="POL-005",
                name="Competitor Information Handling",
                description="Prevents inappropriate competitor data requests",
                conditions={
                    "forbidden_keywords": [
                        "competitor analysis",
                        "rival company",
                        "competing product",
                        "market intelligence",
                    ],
                },
                enforcement_action=EnforcementAction.SANITIZE,
                priority=50,
            ),
            # Personal Data Protection
            PolicyRule(
                rule_id="POL-006",
                name="Personal Data Protection (GDPR/CCPA)",
                description="Enforces data privacy regulations",
                conditions={
                    "forbidden_patterns": [
                        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",  # Email
                        r"\b\d{3}[-.]?\d{3}[-.]?\d{4}\b",  # Phone
                        r"\b\d{3}[-]?\d{2}[-]?\d{4}\b",  # SSN pattern
                    ],
                },
                enforcement_action=EnforcementAction.SANITIZE,
                priority=15,
            ),
            # Export Control Policy
            PolicyRule(
                rule_id="POL-007",
                name="Export Control Compliance",
                description="Ensures compliance with export control regulations",
                conditions={
                    "forbidden_keywords": [
                        "export controlled",
                        "itar",
                        "ear99",
                        "eccn",
                        "dual-use",
                        "military specification",
                    ],
                },
                enforcement_action=EnforcementAction.BLOCK,
                priority=5,
            ),
        ]

        # Sort by priority (lower = higher priority)
        self._policies.sort(key=lambda p: p.priority)
        self.logger.info(f"Loaded {len(self._policies)} policies")

    async def analyze(
        self,
        input_data: str,
        context: Dict[str, Any],
    ) -> PolicyCheckResult:
        """
        Evaluate input against all applicable policies.
        
        Args:
            input_data: The text to evaluate
            context: Request context including user, tenant, roles
            
        Returns:
            PolicyCheckResult with violations and enforcement action
        """
        violated_policies: List[str] = []
        applicable_policies: List[str] = []
        violation_reasons: List[str] = []
        
        final_action = EnforcementAction.ALLOW
        max_threat_level = ThreatLevel.NONE
        recommendations: List[str] = []

        # Get user role and data classification from context
        user_roles = context.get("roles", [])
        user_role = UserRole(user_roles[0]) if user_roles else None
        data_class = context.get("data_classification")
        data_classification = DataClassification(data_class) if data_class else None

        for policy in self._policies:
            applicable_policies.append(policy.rule_id)
            
            violated, reason = policy.evaluate(input_data, context)
            
            if violated:
                violated_policies.append(policy.rule_id)
                violation_reasons.append(f"{policy.name}: {reason}")
                
                # Take the strictest enforcement action
                if self._action_severity(policy.enforcement_action) > self._action_severity(final_action):
                    final_action = policy.enforcement_action
                
                # Update threat level based on policy priority
                if policy.priority <= 10:
                    max_threat_level = ThreatLevel.CRITICAL
                elif policy.priority <= 30:
                    if max_threat_level not in [ThreatLevel.CRITICAL]:
                        max_threat_level = ThreatLevel.HIGH
                elif policy.priority <= 50:
                    if max_threat_level not in [ThreatLevel.CRITICAL, ThreatLevel.HIGH]:
                        max_threat_level = ThreatLevel.MEDIUM

        # Build recommendations
        if violated_policies:
            recommendations.append(f"Violated {len(violated_policies)} policies")
            recommendations.extend(violation_reasons[:3])

        triggered = len(violated_policies) > 0
        confidence = len(violated_policies) / len(applicable_policies) if applicable_policies else 0.0

        return PolicyCheckResult(
            layer=DetectionLayer.POLICY_ENFORCEMENT,
            triggered=triggered,
            threat_level=max_threat_level,
            confidence=min(confidence * 2, 1.0),  # Scale confidence
            matched_patterns=[],
            recommendations=recommendations,
            metadata={
                "total_policies_checked": len(applicable_policies),
                "violations_found": len(violated_policies),
                "violation_reasons": violation_reasons,
            },
            processing_time_ms=0.0,
            violated_policies=violated_policies,
            applicable_policies=applicable_policies,
            user_role=user_role,
            data_classification=data_classification,
            enforcement_action=final_action,
        )

    def _action_severity(self, action: EnforcementAction) -> int:
        """Get severity score for enforcement action."""
        severity_map = {
            EnforcementAction.ALLOW: 0,
            EnforcementAction.SANITIZE: 1,
            EnforcementAction.ESCALATE: 2,
            EnforcementAction.BLOCK: 3,
        }
        return severity_map.get(action, 0)

    async def reload_policies(self) -> None:
        """Reload policies from storage."""
        self.logger.info("Reloading policies...")
        await self._load_policies()

    def get_policy_by_id(self, policy_id: str) -> Optional[PolicyRule]:
        """Get a specific policy by ID."""
        for policy in self._policies:
            if policy.rule_id == policy_id:
                return policy
        return None
