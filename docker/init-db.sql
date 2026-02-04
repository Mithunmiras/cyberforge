-- PROMETHEUS v2.0 - Database Initialization
-- PostgreSQL schema setup

-- Create extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";

-- =============================================================================
-- Tenants Table
-- =============================================================================
CREATE TABLE IF NOT EXISTS tenants (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(100) UNIQUE NOT NULL,
    tier VARCHAR(50) NOT NULL,
    parent_id UUID REFERENCES tenants(id),
    active BOOLEAN DEFAULT true NOT NULL,
    settings JSONB DEFAULT '{}',
    allowed_data_classifications TEXT[] DEFAULT '{}',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX idx_tenants_tier ON tenants(tier);
CREATE INDEX idx_tenants_active ON tenants(active);

-- =============================================================================
-- Users Table
-- =============================================================================
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    username VARCHAR(100) NOT NULL,
    email VARCHAR(255) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(255),
    department VARCHAR(100),
    roles TEXT[] DEFAULT '{}',
    permissions TEXT[] DEFAULT '{}',
    active BOOLEAN DEFAULT true NOT NULL,
    last_login TIMESTAMP WITH TIME ZONE,
    failed_login_attempts INTEGER DEFAULT 0,
    locked_until TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE,
    UNIQUE(tenant_id, username),
    UNIQUE(tenant_id, email)
);

CREATE INDEX idx_users_email ON users(email);
CREATE INDEX idx_users_tenant ON users(tenant_id);

-- =============================================================================
-- API Keys Table
-- =============================================================================
CREATE TABLE IF NOT EXISTS api_keys (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id),
    name VARCHAR(100) NOT NULL,
    key_hash VARCHAR(255) UNIQUE NOT NULL,
    key_prefix VARCHAR(20) NOT NULL,
    scopes TEXT[] DEFAULT '{}',
    rate_limit INTEGER DEFAULT 100,
    active BOOLEAN DEFAULT true NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE,
    last_used_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX idx_api_keys_hash ON api_keys(key_hash);

-- =============================================================================
-- Policies Table
-- =============================================================================
CREATE TABLE IF NOT EXISTS policies (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(100) NOT NULL,
    version VARCHAR(20) NOT NULL,
    description TEXT,
    policy_type VARCHAR(50) NOT NULL,
    rules JSONB NOT NULL,
    conditions JSONB DEFAULT '{}',
    enforcement_action VARCHAR(50) NOT NULL,
    priority INTEGER DEFAULT 100,
    applies_to_tiers TEXT[] DEFAULT '{}',
    applies_to_roles TEXT[] DEFAULT '{}',
    data_classifications TEXT[] DEFAULT '{}',
    active BOOLEAN DEFAULT true NOT NULL,
    effective_from TIMESTAMP WITH TIME ZONE,
    effective_until TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE,
    UNIQUE(tenant_id, slug, version)
);

CREATE INDEX idx_policies_type ON policies(policy_type);
CREATE INDEX idx_policies_active ON policies(active);

-- =============================================================================
-- Audit Logs Table
-- =============================================================================
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP NOT NULL,
    request_id VARCHAR(100) NOT NULL,
    correlation_id VARCHAR(100),
    user_id UUID NOT NULL,
    tenant_id UUID NOT NULL,
    action VARCHAR(100) NOT NULL,
    resource VARCHAR(255),
    prompt_hash VARCHAR(64) NOT NULL,
    enforcement_action VARCHAR(50) NOT NULL,
    threat_level VARCHAR(20),
    risk_score FLOAT,
    triggered_layers TEXT[] DEFAULT '{}',
    triggered_policies TEXT[] DEFAULT '{}',
    processing_time_ms FLOAT,
    source_ip VARCHAR(45),
    user_agent VARCHAR(500),
    metadata JSONB DEFAULT '{}'
);

CREATE INDEX idx_audit_logs_timestamp ON audit_logs(timestamp);
CREATE INDEX idx_audit_logs_request_id ON audit_logs(request_id);
CREATE INDEX idx_audit_logs_user_tenant ON audit_logs(user_id, tenant_id);
CREATE INDEX idx_audit_logs_enforcement ON audit_logs(enforcement_action);

-- =============================================================================
-- Security Events Table
-- =============================================================================
CREATE TABLE IF NOT EXISTS security_events (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP NOT NULL,
    event_type VARCHAR(100) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    description TEXT NOT NULL,
    request_id VARCHAR(100),
    user_id UUID,
    tenant_id UUID,
    source_ip VARCHAR(45),
    detection_layer VARCHAR(50),
    threat_indicators TEXT[] DEFAULT '{}',
    raw_data JSONB DEFAULT '{}',
    response_action VARCHAR(50),
    resolved BOOLEAN DEFAULT false,
    resolved_at TIMESTAMP WITH TIME ZONE,
    resolved_by UUID,
    resolution_notes TEXT
);

CREATE INDEX idx_security_events_timestamp ON security_events(timestamp);
CREATE INDEX idx_security_events_type ON security_events(event_type);
CREATE INDEX idx_security_events_severity ON security_events(severity);

-- =============================================================================
-- Detection Patterns Table
-- =============================================================================
CREATE TABLE IF NOT EXISTS detection_patterns (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255) NOT NULL,
    pattern_type VARCHAR(50) NOT NULL,
    pattern TEXT NOT NULL,
    is_regex BOOLEAN DEFAULT true,
    threat_level VARCHAR(20) NOT NULL,
    category VARCHAR(100),
    description TEXT,
    active BOOLEAN DEFAULT true NOT NULL,
    false_positive_rate FLOAT DEFAULT 0.0,
    last_matched_at TIMESTAMP WITH TIME ZONE,
    match_count INTEGER DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX idx_detection_patterns_type ON detection_patterns(pattern_type);
CREATE INDEX idx_detection_patterns_active ON detection_patterns(active);

-- =============================================================================
-- Seed Data: Default OEM Tenant
-- =============================================================================
INSERT INTO tenants (id, name, slug, tier, active, allowed_data_classifications)
VALUES (
    uuid_generate_v4(),
    'OEM Corporation',
    'oem-main',
    'OEM',
    true,
    ARRAY['public', 'internal', 'confidential', 'restricted', 'top_secret']
) ON CONFLICT (slug) DO NOTHING;

-- =============================================================================
-- Seed Data: Sample Tier-1 Suppliers
-- =============================================================================
INSERT INTO tenants (name, slug, tier, parent_id, active, allowed_data_classifications)
SELECT 
    'Tier-1 Supplier A',
    'tier1-supplier-a',
    'Tier1',
    id,
    true,
    ARRAY['public', 'internal', 'confidential']
FROM tenants WHERE slug = 'oem-main'
ON CONFLICT (slug) DO NOTHING;

INSERT INTO tenants (name, slug, tier, parent_id, active, allowed_data_classifications)
SELECT 
    'Tier-1 Supplier B',
    'tier1-supplier-b',
    'Tier1',
    id,
    true,
    ARRAY['public', 'internal', 'confidential']
FROM tenants WHERE slug = 'oem-main'
ON CONFLICT (slug) DO NOTHING;

COMMIT;
