"""
PROMETHEUS v2.0 - Configuration Management
Centralized configuration with environment variable support and validation.
"""

from functools import lru_cache
from typing import List, Optional

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings with validation and environment variable support."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    app_name: str = "PROMETHEUS"
    app_env: str = "development"
    debug: bool = False
    log_level: str = "INFO"

    # Server
    host: str = "0.0.0.0"
    port: int = 8000
    workers: int = 4

    # Database - PostgreSQL
    database_url: str = Field(
        default="postgresql+asyncpg://prometheus:prometheus@localhost:5432/prometheus_db"
    )
    database_pool_size: int = 20
    database_max_overflow: int = 10

    # MongoDB - Audit Logs
    mongodb_url: str = "mongodb://localhost:27017"
    mongodb_database: str = "prometheus_audit"

    # Redis - Caching & Sessions
    redis_url: str = "redis://localhost:6379/0"
    redis_password: Optional[str] = None

    # Elasticsearch
    elasticsearch_url: str = "http://localhost:9200"
    elasticsearch_index_prefix: str = "prometheus"

    # Authentication
    jwt_secret_key: str = Field(default="change-me-in-production")
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    refresh_token_expire_days: int = 7

    # OpenAI
    openai_api_key: Optional[str] = None
    openai_model: str = "gpt-4-turbo-preview"
    openai_timeout: int = 30

    # Azure OpenAI
    azure_openai_endpoint: Optional[str] = None
    azure_openai_api_key: Optional[str] = None
    azure_openai_deployment: Optional[str] = None

    # Embedding Model
    embedding_model: str = "sentence-transformers/all-MiniLM-L6-v2"
    embedding_cache_size: int = 10000

    # Policy Engine
    policy_sync_interval: int = 60
    policy_cache_ttl: int = 300

    # Rate Limiting
    rate_limit_requests: int = 100
    rate_limit_window: int = 60

    # Monitoring
    prometheus_metrics_port: int = 9090
    enable_metrics: bool = True

    # Security
    cors_origins: str = "http://localhost:3000,http://localhost:5173"
    allowed_hosts: str = "*"
    api_key_header: str = "X-API-Key"

    # Feature Flags
    enable_llm_escalation: bool = True
    enable_output_monitoring: bool = True
    enable_kill_switch: bool = True
    enable_audit_logging: bool = True

    @property
    def cors_origins_list(self) -> List[str]:
        """Parse CORS origins into a list."""
        return [origin.strip() for origin in self.cors_origins.split(",")]

    @property
    def is_production(self) -> bool:
        """Check if running in production environment."""
        return self.app_env.lower() == "production"

    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        """Validate log level."""
        valid_levels = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
        if v.upper() not in valid_levels:
            raise ValueError(f"Invalid log level: {v}. Must be one of {valid_levels}")
        return v.upper()


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance."""
    return Settings()


# Global settings instance
settings = get_settings()
