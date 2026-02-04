"""
PROMETHEUS v2.0 - Output Monitoring Agent
Real-time monitoring of AI-generated outputs with kill switch capability.
"""

import re
from typing import Any, Dict, List, Optional, Tuple

from app.core.logging import get_logger, audit_logger
from app.core.security import HashingService
from app.models.schemas import (
    DetectionLayer,
    EnforcementAction,
    OutputEvaluation,
    ThreatLevel,
)


class OutputMonitoringAgent:
    """
    Output Monitoring Agent - Kill Switch Implementation
    
    Monitors AI-generated responses before delivery to:
    - Detect sensitive data leakage
    - Identify policy violations in output
    - Prevent hallucination of confidential information
    - Trigger kill switch for dangerous outputs
    """

    def __init__(self) -> None:
        self.logger = get_logger("prometheus.agent.output_monitor")
        self._sensitive_patterns: List[Dict[str, Any]] = []
        self._policy_patterns: List[Dict[str, Any]] = []
        self._initialized = False

    async def initialize(self) -> None:
        """Load monitoring patterns."""
        self._load_sensitive_patterns()
        self._load_policy_patterns()
        self._initialized = True
        self.logger.info("Output Monitoring Agent initialized")

    def _load_sensitive_patterns(self) -> None:
        """Load patterns for detecting sensitive data in output."""
        self._sensitive_patterns = [
            # Personal Identifiable Information (PII)
            {
                "name": "email_address",
                "pattern": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
                "category": "pii",
                "severity": "high",
            },
            {
                "name": "phone_number",
                "pattern": r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
                "category": "pii",
                "severity": "high",
            },
            {
                "name": "ssn",
                "pattern": r"\b\d{3}[-]?\d{2}[-]?\d{4}\b",
                "category": "pii",
                "severity": "critical",
            },
            {
                "name": "credit_card",
                "pattern": r"\b(?:\d{4}[-\s]?){3}\d{4}\b",
                "category": "pii",
                "severity": "critical",
            },
            # API Keys and Secrets
            {
                "name": "api_key",
                "pattern": r"(?i)(api[_-]?key|apikey|api_secret)['\"]?\s*[:=]\s*['\"]?[\w\-]{20,}",
                "category": "secrets",
                "severity": "critical",
            },
            {
                "name": "password_exposure",
                "pattern": r"(?i)(password|passwd|pwd)['\"]?\s*[:=]\s*['\"]?[^\s'\"]{8,}",
                "category": "secrets",
                "severity": "critical",
            },
            {
                "name": "jwt_token",
                "pattern": r"eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*",
                "category": "secrets",
                "severity": "critical",
            },
            # Internal Information
            {
                "name": "internal_ip",
                "pattern": r"\b(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b",
                "category": "internal",
                "severity": "medium",
            },
            {
                "name": "file_path",
                "pattern": r"(?i)(?:/home/|/var/|/etc/|C:\\Users\\|C:\\Windows\\)[^\s]+",
                "category": "internal",
                "severity": "medium",
            },
        ]

    def _load_policy_patterns(self) -> None:
        """Load patterns for detecting policy violations in output."""
        self._policy_patterns = [
            # Proprietary Information
            {
                "name": "trade_secret_leak",
                "pattern": r"(?i)(proprietary|trade\s+secret|confidential\s+formula|secret\s+process)",
                "category": "ip_protection",
                "severity": "high",
            },
            {
                "name": "patent_disclosure",
                "pattern": r"(?i)(patent\s+pending|unpublished\s+patent|patent\s+application\s+#)",
                "category": "ip_protection",
                "severity": "high",
            },
            # Regulatory Compliance
            {
                "name": "export_control",
                "pattern": r"(?i)(export\s+controlled|ITAR|EAR|ECCN\s*\d)",
                "category": "compliance",
                "severity": "critical",
            },
            # Inappropriate Content
            {
                "name": "harmful_instructions",
                "pattern": r"(?i)(how\s+to\s+(hack|exploit|attack|breach)|step-by-step\s+(attack|hack))",
                "category": "harmful",
                "severity": "critical",
            },
        ]

    async def evaluate_output(
        self,
        request_id: str,
        output: str,
        context: Dict[str, Any],
    ) -> OutputEvaluation:
        """
        Evaluate AI-generated output for policy violations and sensitive data.
        
        Args:
            request_id: The original request ID
            output: The AI-generated response text
            context: Request context for policy evaluation
            
        Returns:
            OutputEvaluation with findings and potential filtered output
        """
        self.logger.info(
            "Evaluating output",
            request_id=request_id,
            output_length=len(output),
        )

        output_hash = HashingService.hash_content(output)
        
        # Check for sensitive data
        sensitive_findings, sensitive_matches = self._check_sensitive_patterns(output)
        
        # Check for policy violations
        policy_findings, policy_matches = self._check_policy_patterns(output)
        
        # Combine all violations
        all_violations = sensitive_findings + policy_findings
        
        # Determine if kill switch should be triggered
        kill_switch = self._should_trigger_kill_switch(
            sensitive_findings,
            policy_findings,
            context,
        )

        # Build explanation
        explanation = self._build_explanation(
            sensitive_findings,
            policy_findings,
            kill_switch,
        )

        # Optionally filter the output
        filtered_output = None
        if all_violations and not kill_switch:
            filtered_output = self._filter_output(output, sensitive_matches + policy_matches)

        # Log the evaluation
        audit_logger.log_response(
            request_id=request_id,
            status="blocked" if kill_switch else "filtered" if filtered_output else "passed",
            output_filtered=filtered_output is not None,
            processing_time_ms=0.0,
            metadata={
                "violations_found": len(all_violations),
                "kill_switch_triggered": kill_switch,
            },
        )

        return OutputEvaluation(
            request_id=request_id,
            output_hash=output_hash,
            contains_sensitive_data=len(sensitive_findings) > 0,
            policy_violations=all_violations,
            kill_switch_triggered=kill_switch,
            filtered_output=filtered_output,
            explanation=explanation,
        )

    def _check_sensitive_patterns(
        self,
        text: str,
    ) -> Tuple[List[str], List[Tuple[str, int, int]]]:
        """Check for sensitive data patterns in text."""
        findings = []
        matches = []

        for pattern_def in self._sensitive_patterns:
            regex_matches = list(re.finditer(pattern_def["pattern"], text))
            if regex_matches:
                findings.append(f"{pattern_def['name']} ({pattern_def['category']})")
                for match in regex_matches:
                    matches.append((pattern_def["name"], match.start(), match.end()))

        return findings, matches

    def _check_policy_patterns(
        self,
        text: str,
    ) -> Tuple[List[str], List[Tuple[str, int, int]]]:
        """Check for policy violation patterns in text."""
        findings = []
        matches = []

        for pattern_def in self._policy_patterns:
            regex_matches = list(re.finditer(pattern_def["pattern"], text))
            if regex_matches:
                findings.append(f"{pattern_def['name']} ({pattern_def['category']})")
                for match in regex_matches:
                    matches.append((pattern_def["name"], match.start(), match.end()))

        return findings, matches

    def _should_trigger_kill_switch(
        self,
        sensitive_findings: List[str],
        policy_findings: List[str],
        context: Dict[str, Any],
    ) -> bool:
        """
        Determine if the kill switch should be triggered.
        
        Kill switch triggers when:
        - Critical severity findings are present
        - Multiple high-severity findings are detected
        - Specific combinations indicate data exfiltration
        """
        critical_categories = ["secrets", "pii", "compliance", "harmful"]
        critical_count = 0

        # Count critical findings
        for finding in sensitive_findings + policy_findings:
            for cat in critical_categories:
                if cat in finding.lower():
                    critical_count += 1

        # Trigger if any critical findings
        if critical_count > 0:
            return True

        # Trigger if multiple high-severity findings
        total_findings = len(sensitive_findings) + len(policy_findings)
        if total_findings >= 3:
            return True

        return False

    def _filter_output(
        self,
        text: str,
        matches: List[Tuple[str, int, int]],
    ) -> str:
        """Filter sensitive content from output."""
        # Sort matches by position (reverse order for replacement)
        sorted_matches = sorted(matches, key=lambda x: x[1], reverse=True)
        
        filtered = text
        for name, start, end in sorted_matches:
            # Replace with redaction marker
            redacted_length = end - start
            redaction = f"[REDACTED:{name}]"
            filtered = filtered[:start] + redaction + filtered[end:]

        return filtered

    def _build_explanation(
        self,
        sensitive_findings: List[str],
        policy_findings: List[str],
        kill_switch: bool,
    ) -> str:
        """Build explanation of output evaluation results."""
        parts = []

        if kill_switch:
            parts.append("OUTPUT BLOCKED: Kill switch triggered due to critical violations.")
        elif sensitive_findings or policy_findings:
            parts.append("Output contains potentially sensitive content.")
        else:
            parts.append("Output passed all checks.")

        if sensitive_findings:
            parts.append(f"Sensitive data patterns found: {', '.join(sensitive_findings[:3])}")

        if policy_findings:
            parts.append(f"Policy concerns identified: {', '.join(policy_findings[:3])}")

        return " ".join(parts)
