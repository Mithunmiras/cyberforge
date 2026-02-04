"""
PROMETHEUS v2.0 - Detection Coordinator Agent
Orchestrates the multi-agent detection pipeline.
"""

import asyncio
from datetime import datetime
from typing import Any, Dict, List, Optional
import time

from app.agents.base import AgentContext, BaseAgent
from app.agents.static_analysis import StaticAnalysisAgent
from app.agents.semantic_risk import SemanticRiskAgent
from app.agents.policy_enforcement import PolicyEnforcementAgent
from app.core.logging import get_logger, audit_logger
from app.core.security import HashingService
from app.models.schemas import (
    DetectionLayer,
    DetectionResult,
    EnforcementAction,
    EnforcementDecision,
    ThreatLevel,
)


class DetectionCoordinatorAgent:
    """
    Detection Coordinator Agent
    
    Orchestrates the multi-agent detection pipeline:
    1. Routes requests through detection layers
    2. Aggregates results from all agents
    3. Makes final enforcement decisions
    4. Ensures no single agent has override authority
    """

    def __init__(self) -> None:
        self.logger = get_logger("prometheus.coordinator")
        
        # Initialize detection agents
        self.static_agent = StaticAnalysisAgent()
        self.semantic_agent = SemanticRiskAgent()
        self.policy_agent = PolicyEnforcementAgent()
        
        # Configuration
        self.early_termination_threshold = ThreatLevel.CRITICAL
        self._initialized = False

    async def initialize(self) -> None:
        """Initialize all detection agents."""
        self.logger.info("Initializing Detection Coordinator...")
        
        await asyncio.gather(
            self.static_agent.initialize(),
            self.semantic_agent.initialize(),
            self.policy_agent.initialize(),
        )
        
        self._initialized = True
        self.logger.info("Detection Coordinator initialized successfully")

    async def shutdown(self) -> None:
        """Shutdown all detection agents."""
        self.logger.info("Shutting down Detection Coordinator...")
        
        await asyncio.gather(
            self.static_agent.shutdown(),
            self.semantic_agent.shutdown(),
            self.policy_agent.shutdown(),
        )
        
        self._initialized = False

    async def process_request(
        self,
        request_id: str,
        prompt: str,
        context: Dict[str, Any],
    ) -> EnforcementDecision:
        """
        Process a request through the full detection pipeline.
        
        Args:
            request_id: Unique request identifier
            prompt: The user's prompt text
            context: Request context (user, tenant, roles, etc.)
            
        Returns:
            EnforcementDecision with final action and explanation
        """
        start_time = time.perf_counter()
        
        self.logger.info(
            "Starting detection pipeline",
            request_id=request_id,
            prompt_length=len(prompt),
        )

        # Create agent context
        agent_context = AgentContext(
            request_id=request_id,
            user_id=context.get("user_id", "unknown"),
            tenant_id=context.get("tenant_id", "unknown"),
            roles=context.get("roles", []),
            data_classification=context.get("data_classification"),
        )

        detection_results: List[DetectionResult] = []
        triggered_layers: List[DetectionLayer] = []

        # Layer 1: Static Analysis
        static_result = await self.static_agent.execute(prompt, context)
        detection_results.append(static_result)
        agent_context.add_detection_result(static_result)
        
        if static_result.triggered:
            triggered_layers.append(DetectionLayer.STATIC_ANALYSIS)
            
            # Early termination for critical threats
            if static_result.threat_level == ThreatLevel.CRITICAL:
                return self._create_decision(
                    request_id=request_id,
                    action=EnforcementAction.BLOCK,
                    threat_level=ThreatLevel.CRITICAL,
                    reason="Critical threat detected by static analysis",
                    triggered_layers=triggered_layers,
                    detection_results=detection_results,
                    start_time=start_time,
                )

        # Layer 2: Semantic Risk Analysis
        semantic_result = await self.semantic_agent.execute(prompt, context)
        detection_results.append(semantic_result)
        agent_context.add_detection_result(semantic_result)
        
        if semantic_result.triggered:
            triggered_layers.append(DetectionLayer.SEMANTIC_RISK)

        # Layer 3: Policy Enforcement
        policy_result = await self.policy_agent.execute(prompt, context)
        detection_results.append(policy_result)
        agent_context.add_detection_result(policy_result)
        
        if policy_result.triggered:
            triggered_layers.append(DetectionLayer.POLICY_ENFORCEMENT)

        # Aggregate results and make final decision
        decision = self._aggregate_decisions(
            request_id=request_id,
            detection_results=detection_results,
            triggered_layers=triggered_layers,
            context=context,
            start_time=start_time,
        )

        # Log the decision for audit
        prompt_hash = HashingService.hash_prompt(prompt)
        audit_logger.log_decision(
            request_id=request_id,
            decision=decision.action.value,
            triggered_rules=[],
            risk_score=self._calculate_aggregate_risk(detection_results),
            enforcement_action=decision.action.value,
            metadata={
                "triggered_layers": [l.value for l in triggered_layers],
                "prompt_hash": prompt_hash,
            },
        )

        return decision

    def _aggregate_decisions(
        self,
        request_id: str,
        detection_results: List[DetectionResult],
        triggered_layers: List[DetectionLayer],
        context: Dict[str, Any],
        start_time: float,
    ) -> EnforcementDecision:
        """
        Aggregate results from all detection layers into a final decision.
        
        Implements consensus-based decision making - no single agent can override.
        """
        # Collect threat levels and actions
        threat_levels = [r.threat_level for r in detection_results]
        max_threat = max(threat_levels, key=lambda t: self._threat_value(t))

        # Count agents recommending each action
        action_votes = {
            EnforcementAction.ALLOW: 0,
            EnforcementAction.SANITIZE: 0,
            EnforcementAction.BLOCK: 0,
            EnforcementAction.ESCALATE: 0,
        }

        for result in detection_results:
            if hasattr(result, "enforcement_action"):
                action_votes[result.enforcement_action] += 1
            elif result.threat_level in [ThreatLevel.HIGH, ThreatLevel.CRITICAL]:
                action_votes[EnforcementAction.BLOCK] += 1
            elif result.threat_level == ThreatLevel.MEDIUM:
                action_votes[EnforcementAction.SANITIZE] += 1
            else:
                action_votes[EnforcementAction.ALLOW] += 1

        # Determine final action based on votes and threat level
        if max_threat == ThreatLevel.CRITICAL or action_votes[EnforcementAction.BLOCK] >= 2:
            final_action = EnforcementAction.BLOCK
        elif max_threat == ThreatLevel.HIGH or action_votes[EnforcementAction.BLOCK] >= 1:
            # High threat but not unanimous block - consider escalation
            if len(triggered_layers) == 1:
                final_action = EnforcementAction.ESCALATE
            else:
                final_action = EnforcementAction.BLOCK
        elif action_votes[EnforcementAction.SANITIZE] >= 1:
            final_action = EnforcementAction.SANITIZE
        else:
            final_action = EnforcementAction.ALLOW

        # Build explanation
        explanation = self._build_explanation(
            final_action,
            max_threat,
            triggered_layers,
            detection_results,
        )

        # Collect violated policies
        violated_policies = []
        for result in detection_results:
            if hasattr(result, "violated_policies"):
                violated_policies.extend(result.violated_policies)

        return self._create_decision(
            request_id=request_id,
            action=final_action,
            threat_level=max_threat,
            reason=explanation,
            triggered_layers=triggered_layers,
            detection_results=detection_results,
            start_time=start_time,
            violated_policies=violated_policies,
        )

    def _create_decision(
        self,
        request_id: str,
        action: EnforcementAction,
        threat_level: ThreatLevel,
        reason: str,
        triggered_layers: List[DetectionLayer],
        detection_results: List[DetectionResult],
        start_time: float,
        violated_policies: Optional[List[str]] = None,
        sanitized_content: Optional[str] = None,
    ) -> EnforcementDecision:
        """Create an enforcement decision."""
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        
        return EnforcementDecision(
            request_id=request_id,
            action=action,
            threat_level=threat_level,
            primary_reason=reason,
            triggered_layers=triggered_layers,
            violated_policies=violated_policies or [],
            detection_results=detection_results,
            sanitized_content=sanitized_content,
            explanation=reason,
            total_processing_time_ms=elapsed_ms,
            timestamp=datetime.utcnow(),
        )

    def _build_explanation(
        self,
        action: EnforcementAction,
        threat_level: ThreatLevel,
        triggered_layers: List[DetectionLayer],
        results: List[DetectionResult],
    ) -> str:
        """Build a human-readable explanation of the decision."""
        explanations = []

        if action == EnforcementAction.ALLOW:
            return "Request passed all security checks and policy validations."

        if threat_level != ThreatLevel.NONE:
            explanations.append(f"Threat level: {threat_level.value.upper()}")

        if triggered_layers:
            layer_names = [l.value.replace("_", " ").title() for l in triggered_layers]
            explanations.append(f"Triggered layers: {', '.join(layer_names)}")

        # Add specific findings from each result
        for result in results:
            if result.triggered and result.recommendations:
                explanations.append(result.recommendations[0])

        if action == EnforcementAction.BLOCK:
            explanations.insert(0, "Request blocked due to security concerns.")
        elif action == EnforcementAction.SANITIZE:
            explanations.insert(0, "Request requires sanitization before processing.")
        elif action == EnforcementAction.ESCALATE:
            explanations.insert(0, "Request requires manual review.")

        return " ".join(explanations)

    def _threat_value(self, threat: ThreatLevel) -> int:
        """Convert threat level to numeric value."""
        mapping = {
            ThreatLevel.NONE: 0,
            ThreatLevel.LOW: 1,
            ThreatLevel.MEDIUM: 2,
            ThreatLevel.HIGH: 3,
            ThreatLevel.CRITICAL: 4,
        }
        return mapping.get(threat, 0)

    def _calculate_aggregate_risk(self, results: List[DetectionResult]) -> float:
        """Calculate aggregate risk score from all detection results."""
        if not results:
            return 0.0
        
        risk_scores = []
        for result in results:
            if hasattr(result, "risk_score"):
                risk_scores.append(result.risk_score)
            else:
                # Convert threat level to risk score
                threat_risk = {
                    ThreatLevel.NONE: 0.0,
                    ThreatLevel.LOW: 0.25,
                    ThreatLevel.MEDIUM: 0.5,
                    ThreatLevel.HIGH: 0.75,
                    ThreatLevel.CRITICAL: 1.0,
                }
                risk_scores.append(threat_risk.get(result.threat_level, 0.0))
        
        # Use weighted average with emphasis on higher scores
        if not risk_scores:
            return 0.0
        
        max_risk = max(risk_scores)
        avg_risk = sum(risk_scores) / len(risk_scores)
        
        # Weighted: 60% max, 40% average
        return round(0.6 * max_risk + 0.4 * avg_risk, 3)
