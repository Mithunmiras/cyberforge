"""
PROMETHEUS v2.0 - Audit & Explainability Agent
Generates compliance logs and human-readable explanations for all decisions.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import uuid4

from app.core.logging import get_logger, audit_logger
from app.core.security import HashingService
from app.models.schemas import (
    AuditLogEntry,
    DetectionLayer,
    DetectionResult,
    EnforcementAction,
    EnforcementDecision,
    ThreatLevel,
)


class AuditExplainabilityAgent:
    """
    Audit & Explainability Agent
    
    Responsible for:
    - Generating detailed audit logs for compliance
    - Creating human-readable explanations of decisions
    - Producing evidence for regulatory requirements
    - Supporting forensic analysis capabilities
    """

    def __init__(self) -> None:
        self.logger = get_logger("prometheus.agent.audit")

    def create_audit_entry(
        self,
        request_id: str,
        prompt: str,
        user_id: str,
        tenant_id: str,
        decision: EnforcementDecision,
        source_ip: Optional[str] = None,
        user_agent: Optional[str] = None,
        additional_metadata: Optional[Dict[str, Any]] = None,
    ) -> AuditLogEntry:
        """
        Create a complete audit log entry for a request.
        
        This entry contains all information needed for:
        - Regulatory compliance (SOC2, ISO27001, etc.)
        - Forensic investigation
        - Supplier accountability
        - Policy effectiveness analysis
        """
        # Hash the prompt for the audit trail
        prompt_hash = HashingService.hash_prompt(prompt)

        # Extract triggered layers
        detection_layers = [layer for layer in decision.triggered_layers]

        # Build comprehensive metadata
        metadata = {
            "decision_explanation": decision.explanation,
            "detection_summary": self._summarize_detections(decision.detection_results),
            "policy_context": {
                "violated_policies": decision.violated_policies,
                "enforcement_action": decision.action.value,
            },
        }
        
        if additional_metadata:
            metadata.update(additional_metadata)

        entry = AuditLogEntry(
            id=uuid4(),
            request_id=request_id,
            timestamp=datetime.utcnow(),
            user_id=user_id,
            tenant_id=tenant_id,
            action="ai_request",
            resource="prompt_processing",
            prompt_hash=prompt_hash,
            enforcement_action=decision.action,
            threat_level=decision.threat_level,
            triggered_policies=decision.violated_policies,
            detection_layers_triggered=detection_layers,
            processing_time_ms=decision.total_processing_time_ms,
            source_ip=source_ip,
            user_agent=user_agent,
            metadata=metadata,
        )

        # Log to audit trail
        audit_logger.log_decision(
            request_id=request_id,
            decision=decision.action.value,
            triggered_rules=decision.violated_policies,
            risk_score=self._calculate_risk_score(decision),
            enforcement_action=decision.action.value,
            metadata=metadata,
        )

        return entry

    def generate_explanation(
        self,
        decision: EnforcementDecision,
        detail_level: str = "standard",
    ) -> Dict[str, Any]:
        """
        Generate a human-readable explanation of an enforcement decision.
        
        Args:
            decision: The enforcement decision to explain
            detail_level: One of "minimal", "standard", "detailed"
            
        Returns:
            Dictionary with explanation components
        """
        explanation = {
            "summary": self._generate_summary(decision),
            "action_taken": self._explain_action(decision.action),
            "threat_assessment": self._explain_threat_level(decision.threat_level),
        }

        if detail_level in ["standard", "detailed"]:
            explanation["triggered_detections"] = self._explain_detections(
                decision.detection_results
            )
            explanation["policy_violations"] = self._explain_violations(
                decision.violated_policies
            )

        if detail_level == "detailed":
            explanation["technical_details"] = {
                "triggered_layers": [l.value for l in decision.triggered_layers],
                "processing_time_ms": decision.total_processing_time_ms,
                "detection_breakdown": [
                    self._result_to_dict(r) for r in decision.detection_results
                ],
            }
            explanation["recommendations"] = self._generate_recommendations(decision)

        return explanation

    def _generate_summary(self, decision: EnforcementDecision) -> str:
        """Generate a one-line summary of the decision."""
        action_descriptions = {
            EnforcementAction.ALLOW: "Request approved and processed normally",
            EnforcementAction.SANITIZE: "Request processed after content sanitization",
            EnforcementAction.BLOCK: "Request blocked due to security concerns",
            EnforcementAction.ESCALATE: "Request flagged for manual review",
        }
        
        base = action_descriptions.get(decision.action, "Request processed")
        
        if decision.threat_level in [ThreatLevel.HIGH, ThreatLevel.CRITICAL]:
            base += f" (Threat Level: {decision.threat_level.value.upper()})"
        
        return base

    def _explain_action(self, action: EnforcementAction) -> Dict[str, str]:
        """Explain what the enforcement action means."""
        explanations = {
            EnforcementAction.ALLOW: {
                "action": "ALLOW",
                "meaning": "The request was deemed safe and compliant with all policies",
                "impact": "Request processed normally by the AI system",
            },
            EnforcementAction.SANITIZE: {
                "action": "SANITIZE",
                "meaning": "The request contained content that required modification",
                "impact": "Potentially sensitive or policy-violating content was removed or modified before processing",
            },
            EnforcementAction.BLOCK: {
                "action": "BLOCK",
                "meaning": "The request was identified as a security threat or policy violation",
                "impact": "Request was not processed; no response generated",
            },
            EnforcementAction.ESCALATE: {
                "action": "ESCALATE",
                "meaning": "The request requires human review to make a final determination",
                "impact": "Request queued for security team review",
            },
        }
        return explanations.get(action, {"action": action.value, "meaning": "Unknown", "impact": "Unknown"})

    def _explain_threat_level(self, threat_level: ThreatLevel) -> Dict[str, str]:
        """Explain the threat level assessment."""
        explanations = {
            ThreatLevel.NONE: {
                "level": "NONE",
                "description": "No security threats detected",
                "confidence": "The request appears to be benign",
            },
            ThreatLevel.LOW: {
                "level": "LOW",
                "description": "Minor security indicators present",
                "confidence": "Low likelihood of malicious intent",
            },
            ThreatLevel.MEDIUM: {
                "level": "MEDIUM",
                "description": "Moderate security concerns identified",
                "confidence": "Request may contain potentially harmful content",
            },
            ThreatLevel.HIGH: {
                "level": "HIGH",
                "description": "Significant security threat detected",
                "confidence": "Strong indicators of malicious intent or policy violation",
            },
            ThreatLevel.CRITICAL: {
                "level": "CRITICAL",
                "description": "Severe security threat requiring immediate action",
                "confidence": "Clear evidence of attack or serious policy violation",
            },
        }
        return explanations.get(threat_level, {"level": threat_level.value, "description": "Unknown", "confidence": "Unknown"})

    def _explain_detections(self, results: List[DetectionResult]) -> List[Dict[str, Any]]:
        """Explain each detection layer's findings."""
        explanations = []
        
        layer_descriptions = {
            DetectionLayer.STATIC_ANALYSIS: "Pattern-based security scanning",
            DetectionLayer.SEMANTIC_RISK: "AI-powered intent analysis",
            DetectionLayer.POLICY_ENFORCEMENT: "OEM policy compliance check",
            DetectionLayer.OUTPUT_MONITORING: "Response content monitoring",
        }
        
        for result in results:
            explanation = {
                "layer": result.layer.value,
                "description": layer_descriptions.get(result.layer, "Security analysis"),
                "triggered": result.triggered,
                "threat_level": result.threat_level.value,
            }
            
            if result.triggered:
                explanation["findings"] = result.recommendations[:3] if result.recommendations else []
            
            explanations.append(explanation)
        
        return explanations

    def _explain_violations(self, violations: List[str]) -> List[Dict[str, str]]:
        """Explain policy violations."""
        if not violations:
            return [{"status": "No policy violations detected"}]
        
        return [
            {"policy_id": v, "status": "violated"}
            for v in violations
        ]

    def _generate_recommendations(self, decision: EnforcementDecision) -> List[str]:
        """Generate actionable recommendations based on the decision."""
        recommendations = []
        
        if decision.action == EnforcementAction.BLOCK:
            recommendations.extend([
                "Review the request content for potential security threats",
                "Consider whether the user requires additional training",
                "Check if legitimate business needs are being blocked incorrectly",
            ])
        elif decision.action == EnforcementAction.SANITIZE:
            recommendations.extend([
                "Verify the sanitized content meets user requirements",
                "Consider adjusting policies if sanitization is too aggressive",
            ])
        elif decision.action == EnforcementAction.ESCALATE:
            recommendations.extend([
                "Assign to security team for manual review",
                "Gather additional context from the user if needed",
                "Document the final decision for future reference",
            ])
        
        if decision.threat_level in [ThreatLevel.HIGH, ThreatLevel.CRITICAL]:
            recommendations.append("Consider additional monitoring for this user/tenant")
        
        return recommendations

    def _summarize_detections(self, results: List[DetectionResult]) -> Dict[str, Any]:
        """Create a summary of all detection results."""
        summary = {
            "total_layers_executed": len(results),
            "layers_triggered": sum(1 for r in results if r.triggered),
            "max_threat_level": max((r.threat_level for r in results), default=ThreatLevel.NONE).value,
        }
        return summary

    def _calculate_risk_score(self, decision: EnforcementDecision) -> float:
        """Calculate an aggregate risk score for the decision."""
        threat_scores = {
            ThreatLevel.NONE: 0.0,
            ThreatLevel.LOW: 0.25,
            ThreatLevel.MEDIUM: 0.5,
            ThreatLevel.HIGH: 0.75,
            ThreatLevel.CRITICAL: 1.0,
        }
        return threat_scores.get(decision.threat_level, 0.0)

    def _result_to_dict(self, result: DetectionResult) -> Dict[str, Any]:
        """Convert a detection result to a dictionary."""
        return {
            "layer": result.layer.value,
            "triggered": result.triggered,
            "threat_level": result.threat_level.value,
            "confidence": result.confidence,
            "matched_patterns": result.matched_patterns,
            "processing_time_ms": result.processing_time_ms,
        }
