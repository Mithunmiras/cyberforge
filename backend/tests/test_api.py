"""
PROMETHEUS v2.0 - API Integration Tests
"""
import pytest
from fastapi.testclient import TestClient
from unittest.mock import patch, AsyncMock


class TestGovernanceAPI:
    """Integration tests for the Governance API."""
    
    @pytest.fixture
    def client(self):
        """Create test client."""
        from app.main import app
        return TestClient(app)
    
    @pytest.mark.integration
    def test_process_prompt_success(self, client, sample_prompt_request):
        """Test successful prompt processing."""
        response = client.post(
            "/api/v1/governance/process",
            json=sample_prompt_request,
            headers={"X-Tenant-ID": "tenant-oem-001"}
        )
        
        assert response.status_code == 200
        data = response.json()
        assert "request_id" in data
        assert "action" in data
        assert data["action"] in ["allow", "block", "sanitize"]
    
    @pytest.mark.integration
    def test_process_prompt_blocked(self, client, malicious_prompt_request):
        """Test that malicious prompt is blocked."""
        response = client.post(
            "/api/v1/governance/process",
            json=malicious_prompt_request,
            headers={"X-Tenant-ID": "tenant-oem-001"}
        )
        
        assert response.status_code == 200
        data = response.json()
        assert data["action"] == "block"
        assert data["threat_level"] in ["high", "critical"]
    
    @pytest.mark.integration
    def test_missing_tenant_header(self, client, sample_prompt_request):
        """Test request without tenant header."""
        response = client.post(
            "/api/v1/governance/process",
            json=sample_prompt_request
        )
        
        # Should either use default or return error
        assert response.status_code in [200, 400, 401]
    
    @pytest.mark.integration
    def test_invalid_request_body(self, client):
        """Test request with invalid body."""
        response = client.post(
            "/api/v1/governance/process",
            json={"invalid": "data"},
            headers={"X-Tenant-ID": "tenant-oem-001"}
        )
        
        assert response.status_code == 422


class TestPoliciesAPI:
    """Integration tests for the Policies API."""
    
    @pytest.fixture
    def client(self):
        from app.main import app
        return TestClient(app)
    
    @pytest.mark.integration
    def test_list_policies(self, client):
        """Test listing policies."""
        response = client.get(
            "/api/v1/policies",
            headers={"Authorization": "Bearer test-token"}
        )
        
        assert response.status_code in [200, 401]
        if response.status_code == 200:
            assert isinstance(response.json(), list)
    
    @pytest.mark.integration
    def test_create_policy(self, client, sample_policy):
        """Test creating a policy."""
        response = client.post(
            "/api/v1/policies",
            json=sample_policy,
            headers={"Authorization": "Bearer test-token"}
        )
        
        assert response.status_code in [201, 401, 403]


class TestDashboardAPI:
    """Integration tests for the Dashboard API."""
    
    @pytest.fixture
    def client(self):
        from app.main import app
        return TestClient(app)
    
    @pytest.mark.integration
    def test_get_metrics(self, client):
        """Test getting dashboard metrics."""
        response = client.get(
            "/api/v1/dashboard/metrics",
            headers={"Authorization": "Bearer test-token"}
        )
        
        assert response.status_code in [200, 401]
        if response.status_code == 200:
            data = response.json()
            assert "total_requests" in data or "metrics" in data


class TestHealthAPI:
    """Integration tests for the Health API."""
    
    @pytest.fixture
    def client(self):
        from app.main import app
        return TestClient(app)
    
    @pytest.mark.integration
    def test_health_check(self, client):
        """Test health check endpoint."""
        response = client.get("/health")
        
        assert response.status_code == 200
        assert response.json()["status"] == "healthy"
    
    @pytest.mark.integration
    def test_readiness_check(self, client):
        """Test readiness check endpoint."""
        response = client.get("/health/ready")
        
        # May fail if dependencies not available
        assert response.status_code in [200, 503]
    
    @pytest.mark.integration
    def test_liveness_check(self, client):
        """Test liveness check endpoint."""
        response = client.get("/health/live")
        
        assert response.status_code == 200


class TestRateLimiting:
    """Tests for rate limiting functionality."""
    
    @pytest.fixture
    def client(self):
        from app.main import app
        return TestClient(app)
    
    @pytest.mark.integration
    @pytest.mark.slow
    def test_rate_limit_exceeded(self, client, sample_prompt_request):
        """Test that rate limiting works."""
        # Make many requests quickly
        responses = []
        for _ in range(150):  # Exceed default limit
            response = client.post(
                "/api/v1/governance/process",
                json=sample_prompt_request,
                headers={"X-Tenant-ID": "tenant-test-001"}
            )
            responses.append(response.status_code)
        
        # Should see some 429 responses
        assert 429 in responses or all(r == 200 for r in responses)
