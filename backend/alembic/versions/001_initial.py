"""Initial schema

Revision ID: 001_initial
Revises: 
Create Date: 2024-01-01

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = '001_initial'
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Create tenants table
    op.create_table(
        'tenants',
        sa.Column('id', sa.String(50), primary_key=True),
        sa.Column('name', sa.String(255), nullable=False),
        sa.Column('tier', sa.Integer(), nullable=False, default=0),
        sa.Column('data_access_level', sa.String(50), nullable=False, default='standard'),
        sa.Column('allowed_classifications', postgresql.ARRAY(sa.String(50)), nullable=True),
        sa.Column('config', postgresql.JSONB(), nullable=True),
        sa.Column('is_active', sa.Boolean(), nullable=False, default=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), onupdate=sa.func.now()),
    )
    op.create_index('ix_tenants_tier', 'tenants', ['tier'])
    
    # Create users table
    op.create_table(
        'users',
        sa.Column('id', sa.String(50), primary_key=True),
        sa.Column('email', sa.String(255), unique=True, nullable=False),
        sa.Column('hashed_password', sa.String(255), nullable=False),
        sa.Column('name', sa.String(255), nullable=True),
        sa.Column('role', sa.String(50), nullable=False, default='user'),
        sa.Column('tenant_id', sa.String(50), sa.ForeignKey('tenants.id'), nullable=False),
        sa.Column('permissions', postgresql.ARRAY(sa.String(50)), nullable=True),
        sa.Column('is_active', sa.Boolean(), nullable=False, default=True),
        sa.Column('last_login', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), onupdate=sa.func.now()),
    )
    op.create_index('ix_users_email', 'users', ['email'])
    op.create_index('ix_users_tenant_id', 'users', ['tenant_id'])
    
    # Create policies table
    op.create_table(
        'policies',
        sa.Column('id', sa.String(50), primary_key=True),
        sa.Column('name', sa.String(255), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('type', sa.String(50), nullable=False),
        sa.Column('enforcement', sa.String(50), nullable=False, default='block'),
        sa.Column('priority', sa.Integer(), nullable=False, default=100),
        sa.Column('conditions', postgresql.JSONB(), nullable=False),
        sa.Column('actions', postgresql.JSONB(), nullable=True),
        sa.Column('is_enabled', sa.Boolean(), nullable=False, default=True),
        sa.Column('tenant_id', sa.String(50), sa.ForeignKey('tenants.id'), nullable=True),
        sa.Column('created_by', sa.String(50), sa.ForeignKey('users.id'), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), onupdate=sa.func.now()),
    )
    op.create_index('ix_policies_type', 'policies', ['type'])
    op.create_index('ix_policies_priority', 'policies', ['priority'])
    
    # Create audit_logs table
    op.create_table(
        'audit_logs',
        sa.Column('id', sa.String(50), primary_key=True),
        sa.Column('request_id', sa.String(50), nullable=False, unique=True),
        sa.Column('timestamp', sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column('tenant_id', sa.String(50), sa.ForeignKey('tenants.id'), nullable=False),
        sa.Column('user_id', sa.String(50), sa.ForeignKey('users.id'), nullable=True),
        sa.Column('action', sa.String(50), nullable=False),
        sa.Column('threat_level', sa.String(50), nullable=False),
        sa.Column('original_prompt', sa.Text(), nullable=True),
        sa.Column('final_prompt', sa.Text(), nullable=True),
        sa.Column('detection_results', postgresql.JSONB(), nullable=True),
        sa.Column('policy_violations', postgresql.JSONB(), nullable=True),
        sa.Column('explainability', postgresql.JSONB(), nullable=True),
        sa.Column('processing_time_ms', sa.Float(), nullable=True),
        sa.Column('model_id', sa.String(100), nullable=True),
        sa.Column('client_ip', sa.String(45), nullable=True),
    )
    op.create_index('ix_audit_logs_request_id', 'audit_logs', ['request_id'])
    op.create_index('ix_audit_logs_tenant_id', 'audit_logs', ['tenant_id'])
    op.create_index('ix_audit_logs_timestamp', 'audit_logs', ['timestamp'])
    op.create_index('ix_audit_logs_action', 'audit_logs', ['action'])
    
    # Create detection_results table
    op.create_table(
        'detection_results',
        sa.Column('id', sa.String(50), primary_key=True),
        sa.Column('audit_log_id', sa.String(50), sa.ForeignKey('audit_logs.id'), nullable=False),
        sa.Column('agent', sa.String(100), nullable=False),
        sa.Column('threat_detected', sa.Boolean(), nullable=False),
        sa.Column('threat_type', sa.String(100), nullable=True),
        sa.Column('confidence', sa.Float(), nullable=False),
        sa.Column('details', postgresql.JSONB(), nullable=True),
        sa.Column('processing_time_ms', sa.Float(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index('ix_detection_results_audit_log_id', 'detection_results', ['audit_log_id'])
    op.create_index('ix_detection_results_agent', 'detection_results', ['agent'])


def downgrade() -> None:
    op.drop_table('detection_results')
    op.drop_table('audit_logs')
    op.drop_table('policies')
    op.drop_table('users')
    op.drop_table('tenants')
