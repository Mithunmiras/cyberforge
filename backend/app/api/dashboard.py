"""
PROMETHEUS v2.0 - Dashboard API
Real-time metrics and monitoring endpoints.
"""

from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional
import random

from fastapi import APIRouter, Query

from app.core.logging import get_logger
from app.models.schemas import DashboardMetrics, ThreatLevel, EnforcementAction

router = APIRouter(prefix="/api/v1/dashboard", tags=["Dashboard"])
logger = get_logger("prometheus.api.dashboard")


# =============================================================================
# Simulated Metrics Data (replace with actual data sources in production)
# =============================================================================


def _generate_sample_metrics() -> DashboardMetrics:
    """Generate sample metrics for demo purposes."""
    total = random.randint(1000, 5000)
    blocked = int(total * random.uniform(0.02, 0.08))
    sanitized = int(total * random.uniform(0.05, 0.12))
    allowed = total - blocked - sanitized
    
    return DashboardMetrics(
        total_requests=total,
        requests_allowed=allowed,
        requests_blocked=blocked,
        requests_sanitized=sanitized,
        active_threats=random.randint(0, 10),
        policy_violations_24h=random.randint(10, 100),
        average_processing_time_ms=random.uniform(50, 200),
        top_threat_types=[
            {"type": "prompt_injection", "count": random.randint(5, 30)},
            {"type": "data_exfiltration", "count": random.randint(2, 15)},
            {"type": "policy_bypass", "count": random.randint(1, 10)},
            {"type": "privilege_escalation", "count": random.randint(0, 5)},
        ],
        requests_by_tenant={
            "oem-main": random.randint(200, 500),
            "tier1-supplier-a": random.randint(100, 300),
            "tier1-supplier-b": random.randint(100, 300),
            "tier2-supplier-c": random.randint(50, 150),
            "tier2-supplier-d": random.randint(50, 150),
        },
        timestamp=datetime.utcnow(),
    )


# =============================================================================
# API Endpoints
# =============================================================================


@router.get("/metrics", response_model=DashboardMetrics)
async def get_metrics() -> DashboardMetrics:
    """
    Get real-time dashboard metrics.
    
    Returns aggregated statistics about:
    - Request volumes and outcomes
    - Active threats
    - Policy violations
    - Processing performance
    """
    return _generate_sample_metrics()


@router.get("/metrics/timeseries")
async def get_timeseries_metrics(
    metric: str = Query(..., description="Metric to retrieve"),
    interval: str = Query("1h", pattern="^(5m|15m|1h|6h|24h)$"),
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Get time-series metrics for visualization.
    
    Supported metrics:
    - requests: Total request count
    - blocked: Blocked request count
    - threat_level: Average threat level
    - latency: Processing latency
    """
    # Default to last 24 hours
    if end_time is None:
        end_time = datetime.utcnow()
    if start_time is None:
        start_time = end_time - timedelta(hours=24)
    
    # Generate sample time series data
    interval_minutes = {"5m": 5, "15m": 15, "1h": 60, "6h": 360, "24h": 1440}[interval]
    current = start_time
    data_points = []
    
    while current < end_time:
        if metric == "requests":
            value = random.randint(50, 200)
        elif metric == "blocked":
            value = random.randint(1, 15)
        elif metric == "threat_level":
            value = random.uniform(0, 0.5)
        elif metric == "latency":
            value = random.uniform(30, 250)
        else:
            value = 0
        
        data_points.append({
            "timestamp": current.isoformat(),
            "value": value,
        })
        current += timedelta(minutes=interval_minutes)
    
    return {
        "metric": metric,
        "interval": interval,
        "start_time": start_time.isoformat(),
        "end_time": end_time.isoformat(),
        "data": data_points,
    }


@router.get("/threats/active")
async def get_active_threats() -> List[Dict[str, Any]]:
    """
    Get currently active security threats.
    
    Returns threats detected in the last hour that
    require attention or are being actively monitored.
    """
    threat_types = [
        "prompt_injection",
        "data_exfiltration",
        "policy_bypass",
        "semantic_manipulation",
    ]
    
    threats = []
    for i in range(random.randint(0, 5)):
        threats.append({
            "id": f"threat-{i+1:04d}",
            "type": random.choice(threat_types),
            "severity": random.choice(["medium", "high", "critical"]),
            "source_tenant": random.choice(["tier1-a", "tier2-b", "tier2-c"]),
            "detected_at": (datetime.utcnow() - timedelta(minutes=random.randint(1, 60))).isoformat(),
            "status": random.choice(["active", "investigating", "mitigated"]),
            "affected_requests": random.randint(1, 10),
        })
    
    return threats


@router.get("/enforcement/breakdown")
async def get_enforcement_breakdown(
    period: str = Query("24h", pattern="^(1h|24h|7d|30d)$"),
) -> Dict[str, Any]:
    """
    Get breakdown of enforcement actions over time.
    
    Shows distribution of:
    - Allowed requests
    - Sanitized requests
    - Blocked requests
    - Escalated requests
    """
    total = random.randint(1000, 10000)
    
    return {
        "period": period,
        "total_requests": total,
        "breakdown": {
            "allowed": {
                "count": int(total * 0.85),
                "percentage": 85.0,
            },
            "sanitized": {
                "count": int(total * 0.08),
                "percentage": 8.0,
            },
            "blocked": {
                "count": int(total * 0.05),
                "percentage": 5.0,
            },
            "escalated": {
                "count": int(total * 0.02),
                "percentage": 2.0,
            },
        },
        "trend": random.choice(["improving", "stable", "degrading"]),
    }


@router.get("/tenants/summary")
async def get_tenant_summary() -> List[Dict[str, Any]]:
    """
    Get summary of AI governance status per tenant/supplier.
    """
    tenants = [
        {"id": "oem-main", "name": "OEM Corporation", "tier": "OEM"},
        {"id": "tier1-supplier-a", "name": "Tier-1 Supplier A", "tier": "Tier1"},
        {"id": "tier1-supplier-b", "name": "Tier-1 Supplier B", "tier": "Tier1"},
        {"id": "tier2-supplier-c", "name": "Tier-2 Supplier C", "tier": "Tier2"},
        {"id": "tier2-supplier-d", "name": "Tier-2 Supplier D", "tier": "Tier2"},
    ]
    
    summaries = []
    for tenant in tenants:
        total = random.randint(100, 1000)
        blocked = random.randint(0, int(total * 0.1))
        
        summaries.append({
            **tenant,
            "requests_24h": total,
            "blocked_24h": blocked,
            "compliance_score": random.uniform(0.85, 0.99),
            "active_policies": random.randint(5, 15),
            "last_violation": (datetime.utcnow() - timedelta(hours=random.randint(1, 72))).isoformat() if blocked > 0 else None,
            "status": "healthy" if blocked < total * 0.05 else "attention_required",
        })
    
    return summaries


@router.get("/policies/effectiveness")
async def get_policy_effectiveness() -> List[Dict[str, Any]]:
    """
    Get effectiveness metrics for active policies.
    """
    policies = [
        {"id": "POL-001", "name": "IP Protection - Manufacturing"},
        {"id": "POL-002", "name": "Data Classification Enforcement"},
        {"id": "POL-003", "name": "Tier-2 Supplier Restrictions"},
        {"id": "POL-004", "name": "Design Document Protection"},
        {"id": "POL-005", "name": "Competitor Information"},
        {"id": "POL-006", "name": "Personal Data Protection"},
        {"id": "POL-007", "name": "Export Control Compliance"},
    ]
    
    effectiveness = []
    for policy in policies:
        triggers = random.randint(0, 100)
        false_positives = random.randint(0, max(1, triggers // 10))
        
        effectiveness.append({
            **policy,
            "triggers_24h": triggers,
            "false_positive_rate": false_positives / max(triggers, 1),
            "effectiveness_score": random.uniform(0.8, 0.99),
            "last_triggered": (datetime.utcnow() - timedelta(hours=random.randint(0, 48))).isoformat() if triggers > 0 else None,
        })
    
    return effectiveness


@router.get("/alerts/recent")
async def get_recent_alerts(
    limit: int = Query(10, ge=1, le=100),
    severity: Optional[str] = Query(None, pattern="^(low|medium|high|critical)$"),
) -> List[Dict[str, Any]]:
    """
    Get recent security alerts.
    """
    alert_types = [
        "Prompt injection detected",
        "Data exfiltration attempt blocked",
        "Policy violation by Tier-2 supplier",
        "Unusual request pattern detected",
        "Multiple failed authentication attempts",
        "Output kill switch triggered",
    ]
    
    severities = ["low", "medium", "high", "critical"]
    if severity:
        severities = [severity]
    
    alerts = []
    for i in range(limit):
        alerts.append({
            "id": f"alert-{i+1:06d}",
            "type": random.choice(alert_types),
            "severity": random.choice(severities),
            "tenant_id": random.choice(["tier1-a", "tier2-b", "tier2-c", "oem-main"]),
            "timestamp": (datetime.utcnow() - timedelta(minutes=random.randint(1, 1440))).isoformat(),
            "acknowledged": random.choice([True, False]),
            "resolved": random.choice([True, False]) if random.random() > 0.5 else False,
        })
    
    # Sort by timestamp (most recent first)
    alerts.sort(key=lambda x: x["timestamp"], reverse=True)
    
    return alerts
