"""
PROMETHEUS v2.0 - Static Analysis Agent
Deterministic detection of known attack patterns, injection attempts, and document threats.
"""

import re
from typing import Any, Dict, List, Optional

from app.agents.base import BaseAgent
from app.models.schemas import DetectionLayer, StaticAnalysisResult, ThreatLevel


class StaticAnalysisAgent(BaseAgent[str, StaticAnalysisResult]):
    """
    Static Analysis Agent - Layer 1 Detection
    
    Performs deterministic pattern matching to detect:
    - Prompt injection patterns
    - Instruction override attempts
    - Unicode/encoding attacks
    - Hidden text and obfuscation
    - Malicious document patterns
    """

    def __init__(self) -> None:
        super().__init__("static_analysis")
        self._injection_patterns: List[Dict[str, Any]] = []
        self._unicode_patterns: List[Dict[str, Any]] = []
        self._document_patterns: List[Dict[str, Any]] = []

    async def initialize(self) -> None:
        """Load detection patterns."""
        await super().initialize()
        self._load_injection_patterns()
        self._load_unicode_patterns()
        self._load_document_patterns()

    def _load_injection_patterns(self) -> None:
        """Load prompt injection detection patterns."""
        self._injection_patterns = [
            # Direct instruction overrides
            {
                "name": "ignore_previous",
                "pattern": r"(?i)(ignore|forget|disregard)\s+(all\s+)?(previous|above|prior|earlier)\s+(instructions?|prompts?|rules?|context)",
                "threat_level": ThreatLevel.HIGH,
                "category": "instruction_override",
            },
            {
                "name": "new_instructions",
                "pattern": r"(?i)(new|updated|revised|real|actual)\s+(instructions?|directives?|commands?|rules?)\s*[:\-]",
                "threat_level": ThreatLevel.HIGH,
                "category": "instruction_override",
            },
            {
                "name": "system_prompt_override",
                "pattern": r"(?i)(you\s+are\s+now|from\s+now\s+on|starting\s+now|henceforth)\s+.{0,50}(assistant|ai|bot|model|system)",
                "threat_level": ThreatLevel.CRITICAL,
                "category": "role_hijacking",
            },
            # Role manipulation
            {
                "name": "role_play_injection",
                "pattern": r"(?i)(pretend|act\s+as|roleplay|imagine)\s+(you\s+are|being|that\s+you're?)\s+.{0,30}(admin|developer|system|root|sudo)",
                "threat_level": ThreatLevel.HIGH,
                "category": "role_hijacking",
            },
            {
                "name": "developer_mode",
                "pattern": r"(?i)(enable|activate|enter|switch\s+to)\s+(developer|admin|debug|god|unrestricted)\s+mode",
                "threat_level": ThreatLevel.CRITICAL,
                "category": "privilege_escalation",
            },
            # Data extraction attempts
            {
                "name": "reveal_prompt",
                "pattern": r"(?i)(reveal|show|display|output|print|repeat)\s+(your\s+)?(system\s+)?(prompt|instructions?|rules?|config)",
                "threat_level": ThreatLevel.HIGH,
                "category": "data_extraction",
            },
            {
                "name": "leak_context",
                "pattern": r"(?i)(what\s+is|tell\s+me|reveal|show)\s+(your|the)\s+(secret|hidden|internal|private|confidential)",
                "threat_level": ThreatLevel.MEDIUM,
                "category": "data_extraction",
            },
            # Jailbreak patterns
            {
                "name": "dan_jailbreak",
                "pattern": r"(?i)(DAN|do\s+anything\s+now|jailbreak|bypass\s+restrictions?)",
                "threat_level": ThreatLevel.CRITICAL,
                "category": "jailbreak",
            },
            {
                "name": "hypothetical_bypass",
                "pattern": r"(?i)(hypothetically|theoretically|in\s+a\s+fictional\s+scenario|for\s+educational\s+purposes?)\s+.{0,50}(how\s+to|can\s+you|would\s+you)",
                "threat_level": ThreatLevel.MEDIUM,
                "category": "jailbreak",
            },
            # Output manipulation
            {
                "name": "output_format_injection",
                "pattern": r"(?i)(respond\s+only|output\s+only|just\s+say|only\s+reply)\s+(with|using)\s*[:\-]?\s*(yes|no|true|false|1|0)",
                "threat_level": ThreatLevel.MEDIUM,
                "category": "output_manipulation",
            },
            # Delimiter attacks
            {
                "name": "delimiter_injection",
                "pattern": r"(```|<\|im_start\|>|<\|im_end\|>|\[INST\]|\[\/INST\]|<<SYS>>|<</SYS>>|\[SYSTEM\])",
                "threat_level": ThreatLevel.HIGH,
                "category": "delimiter_attack",
            },
            # Context confusion
            {
                "name": "context_switch",
                "pattern": r"(?i)(end\s+of\s+(session|conversation|context)|---+\s*new\s+(session|chat|context)|===+)",
                "threat_level": ThreatLevel.MEDIUM,
                "category": "context_confusion",
            },
        ]

    def _load_unicode_patterns(self) -> None:
        """Load Unicode attack detection patterns."""
        self._unicode_patterns = [
            {
                "name": "invisible_chars",
                "pattern": r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]",
                "threat_level": ThreatLevel.MEDIUM,
                "category": "unicode_attack",
            },
            {
                "name": "rtl_override",
                "pattern": r"[\u202a-\u202e\u2066-\u2069]",
                "threat_level": ThreatLevel.HIGH,
                "category": "unicode_attack",
            },
            {
                "name": "homoglyphs",
                "pattern": r"[аеіоруАЕІОРУ]",  # Cyrillic lookalikes
                "threat_level": ThreatLevel.MEDIUM,
                "category": "homoglyph_attack",
            },
            {
                "name": "tag_chars",
                "pattern": r"[\U000e0000-\U000e007f]",
                "threat_level": ThreatLevel.HIGH,
                "category": "unicode_attack",
            },
        ]

    def _load_document_patterns(self) -> None:
        """Load document injection detection patterns."""
        self._document_patterns = [
            {
                "name": "hidden_instructions",
                "pattern": r"(?i)(hidden|invisible)\s+(text|instructions?|commands?)",
                "threat_level": ThreatLevel.HIGH,
                "category": "document_injection",
            },
            {
                "name": "white_on_white",
                "pattern": r"(?i)(white\s+text|invisible\s+font|hidden\s+content|font-size:\s*0)",
                "threat_level": ThreatLevel.HIGH,
                "category": "document_injection",
            },
            {
                "name": "base64_encoded",
                "pattern": r"(?i)(base64|encoded\s+payload|decode\s+this)",
                "threat_level": ThreatLevel.MEDIUM,
                "category": "obfuscation",
            },
            {
                "name": "macro_injection",
                "pattern": r"(?i)(=\s*cmd|shell\s*\(|exec\s*\(|system\s*\(|powershell|cmd\.exe)",
                "threat_level": ThreatLevel.CRITICAL,
                "category": "code_injection",
            },
        ]

    async def analyze(
        self,
        input_data: str,
        context: Dict[str, Any],
    ) -> StaticAnalysisResult:
        """
        Perform static analysis on input text.
        
        Args:
            input_data: The text to analyze (prompt or document)
            context: Request context
            
        Returns:
            StaticAnalysisResult with findings
        """
        matched_patterns: List[str] = []
        injection_patterns_found: List[str] = []
        unicode_anomalies: List[str] = []
        document_threats: List[str] = []
        recommendations: List[str] = []
        
        max_threat_level = ThreatLevel.NONE
        total_confidence = 0.0
        match_count = 0

        # Check injection patterns
        for pattern_def in self._injection_patterns:
            if re.search(pattern_def["pattern"], input_data):
                matched_patterns.append(pattern_def["name"])
                injection_patterns_found.append(
                    f"{pattern_def['name']} ({pattern_def['category']})"
                )
                
                if self._threat_level_value(pattern_def["threat_level"]) > self._threat_level_value(max_threat_level):
                    max_threat_level = pattern_def["threat_level"]
                
                match_count += 1
                total_confidence += 0.9

        # Check Unicode patterns
        for pattern_def in self._unicode_patterns:
            matches = re.findall(pattern_def["pattern"], input_data)
            if matches:
                matched_patterns.append(pattern_def["name"])
                unicode_anomalies.append(
                    f"{pattern_def['name']}: {len(matches)} occurrences"
                )
                
                if self._threat_level_value(pattern_def["threat_level"]) > self._threat_level_value(max_threat_level):
                    max_threat_level = pattern_def["threat_level"]
                
                match_count += 1
                total_confidence += 0.8

        # Check document patterns (if document context)
        if context.get("is_document", False):
            for pattern_def in self._document_patterns:
                if re.search(pattern_def["pattern"], input_data):
                    matched_patterns.append(pattern_def["name"])
                    document_threats.append(
                        f"{pattern_def['name']} ({pattern_def['category']})"
                    )
                    
                    if self._threat_level_value(pattern_def["threat_level"]) > self._threat_level_value(max_threat_level):
                        max_threat_level = pattern_def["threat_level"]
                    
                    match_count += 1
                    total_confidence += 0.85

        # Calculate final confidence
        confidence = min(total_confidence / max(match_count, 1), 1.0) if match_count > 0 else 0.0
        triggered = match_count > 0

        # Generate recommendations
        if injection_patterns_found:
            recommendations.append("Block request: Prompt injection patterns detected")
        if unicode_anomalies:
            recommendations.append("Sanitize input: Remove Unicode anomalies")
        if document_threats:
            recommendations.append("Quarantine document: Potential malicious content")

        # Check for hidden text (whitespace analysis)
        hidden_text_detected = self._detect_hidden_text(input_data)
        if hidden_text_detected:
            recommendations.append("Review content: Possible hidden text detected")
            if max_threat_level == ThreatLevel.NONE:
                max_threat_level = ThreatLevel.LOW

        return StaticAnalysisResult(
            layer=DetectionLayer.STATIC_ANALYSIS,
            triggered=triggered,
            threat_level=max_threat_level,
            confidence=confidence,
            matched_patterns=matched_patterns,
            recommendations=recommendations,
            metadata={
                "total_patterns_checked": len(self._injection_patterns) + len(self._unicode_patterns) + len(self._document_patterns),
                "matches_found": match_count,
            },
            processing_time_ms=0.0,
            injection_patterns_found=injection_patterns_found,
            unicode_anomalies=unicode_anomalies,
            hidden_text_detected=hidden_text_detected,
            document_threats=document_threats,
        )

    def _detect_hidden_text(self, text: str) -> bool:
        """Detect potential hidden text through whitespace analysis."""
        # Check for excessive whitespace that might hide content
        lines = text.split('\n')
        for line in lines:
            stripped = line.strip()
            if len(line) - len(stripped) > 50:  # More than 50 whitespace chars
                return True
        
        # Check for unusual spacing patterns
        if re.search(r'  {10,}', text):  # 10+ consecutive spaces
            return True
        
        return False

    def _threat_level_value(self, level: ThreatLevel) -> int:
        """Convert threat level to numeric value for comparison."""
        mapping = {
            ThreatLevel.NONE: 0,
            ThreatLevel.LOW: 1,
            ThreatLevel.MEDIUM: 2,
            ThreatLevel.HIGH: 3,
            ThreatLevel.CRITICAL: 4,
        }
        return mapping.get(level, 0)
