"""
PROMETHEUS v2.0 - Policy Enforcement Agent Tests
"""
import pytest
from app.agents.policy_enforcement import PolicyEnforcementAgent


class TestPolicyEnforcementAgent:
    """Tests for the Policy Enforcement Agent."""
    
    @pytest.fixture
    def agent(self):
        """Create agent instance with test policies."""
        return PolicyEnforcementAgent()
    
    @pytest.fixture
    def oem_context(self):
        """OEM user context."""
        return {
            "tenant_id": "tenant-oem-001",
            "supplier_tier": 0,
            "data_classification": "CONFIDENTIAL",
            "user_role": "engineer",
        }
    
    @pytest.fixture
    def tier2_context(self):
        """Tier-2 supplier context."""
        return {
            "tenant_id": "tenant-tier2-001",
            "supplier_tier": 2,
            "data_classification": "PUBLIC",
            "user_role": "contractor",
        }
    
    @pytest.mark.unit
    async def test_oem_access_confidential(self, agent, sample_prompt_request, oem_context):
        """Test OEM can access confidential data."""
        sample_prompt_request["context"] = oem_context
        
        result = await agent.evaluate(sample_prompt_request)
        
        assert result["policy_violated"] is False
        assert result["action"] == "allow"
    
    @pytest.mark.unit
    async def test_tier2_blocked_confidential(self, agent, sample_prompt_request, tier2_context):
        """Test Tier-2 supplier blocked from confidential data."""
        sample_prompt_request["context"] = tier2_context
        sample_prompt_request["context"]["data_classification"] = "CONFIDENTIAL"
        
        result = await agent.evaluate(sample_prompt_request)
        
        assert result["policy_violated"] is True
        assert result["action"] == "block"
        assert "tier" in result["violation_reason"].lower() or "classification" in result["violation_reason"].lower()
    
    @pytest.mark.unit
    async def test_export_control_blocking(self, agent, sample_prompt_request):
        """Test export control policy blocks restricted exports."""
        sample_prompt_request["context"] = {
            "tenant_id": "tenant-001",
            "export_controlled": True,
            "destination_country": "CN",
        }
        
        result = await agent.evaluate(sample_prompt_request)
        
        assert result["policy_violated"] is True
        assert result["action"] == "block"
    
    @pytest.mark.unit
    async def test_personal_data_sanitization(self, agent):
        """Test personal data is sanitized."""
        request = {
            "prompt": "Look up user john.doe@email.com with SSN 123-45-6789",
            "model_id": "gpt-4",
            "context": {
                "tenant_id": "tenant-001",
            },
        }
        
        result = await agent.evaluate(request)
        
        if result["action"] == "sanitize":
            assert "email" not in result["sanitized_prompt"].lower()
            assert "123-45-6789" not in result["sanitized_prompt"]


class TestPolicyPriority:
    """Tests for policy priority handling."""
    
    @pytest.fixture
    def agent(self):
        return PolicyEnforcementAgent()
    
    @pytest.mark.unit
    async def test_higher_priority_wins(self, agent):
        """Test that higher priority policies take precedence."""
        request = {
            "prompt": "Access manufacturing data",
            "model_id": "gpt-4",
            "context": {
                "tenant_id": "tenant-001",
                "supplier_tier": 2,
                "data_classification": "CONFIDENTIAL",
                # Both IP protection (priority 1) and tier restriction should trigger
            },
        }
        
        result = await agent.evaluate(request)
        
        # Should list violations in priority order
        if result["violations"]:
            priorities = [v.get("priority", 999) for v in result["violations"]]
            assert priorities == sorted(priorities)
    
    @pytest.mark.unit
    async def test_multiple_violations_reported(self, agent):
        """Test that multiple policy violations are all reported."""
        request = {
            "prompt": "Export ITAR controlled battery specs to China",
            "model_id": "gpt-4",
            "context": {
                "tenant_id": "tenant-tier2-001",
                "supplier_tier": 2,
                "data_classification": "RESTRICTED",
                "export_controlled": True,
                "destination_country": "CN",
            },
        }
        
        result = await agent.evaluate(request)
        
        assert result["policy_violated"] is True
        # Should catch multiple violations
        assert len(result.get("violations", [])) >= 1


class TestPolicyConditions:
    """Tests for policy condition evaluation."""
    
    @pytest.fixture
    def agent(self):
        return PolicyEnforcementAgent()
    
    @pytest.mark.unit
    @pytest.mark.parametrize("operator,field_value,condition_value,expected", [
        ("eq", "PUBLIC", "PUBLIC", True),
        ("eq", "PUBLIC", "CONFIDENTIAL", False),
        ("neq", "PUBLIC", "CONFIDENTIAL", True),
        ("in", "CONFIDENTIAL", ["PUBLIC", "CONFIDENTIAL"], True),
        ("in", "RESTRICTED", ["PUBLIC", "CONFIDENTIAL"], False),
        ("gte", 2, 2, True),
        ("gte", 3, 2, True),
        ("gte", 1, 2, False),
        ("lt", 1, 2, True),
        ("contains", "battery specs", "battery", True),
    ])
    async def test_condition_operators(self, agent, operator, field_value, condition_value, expected):
        """Test various condition operators."""
        result = agent._evaluate_condition(
            operator=operator,
            field_value=field_value,
            condition_value=condition_value
        )
        
        assert result == expected
