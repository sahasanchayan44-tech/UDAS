"""Strict, fail-closed runtime configuration for UDAS M1.5-R1.

Does NOT define speculative defaults for owner-pending decisions:
- DEC-11-01 (rate-limiter budgets / proxy CIDRs)
- DEC-13-01 (admin session / WebAuthn / recovery lifetimes)
- DEC-14-01 (CORS allowlist / TLS / route exposure)
- PGR-003 (natural credential expiry audit policy)
"""

from __future__ import annotations

import os
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator


class RuntimeConfig(BaseModel):
    """Immutable runtime foundation configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    database_url: SecretStr = Field(
        description="PostgreSQL DSN for the dedicated least-privilege runtime login role."
    )
    db_pool_min_size: int = Field(default=1, ge=1, le=64)
    db_pool_max_size: int = Field(default=5, ge=1, le=128)
    db_pool_timeout_seconds: float = Field(default=2.0, gt=0.0, le=30.0)
    db_connect_timeout_seconds: int = Field(default=3, ge=1, le=30)
    db_statement_timeout_ms: int = Field(default=5000, ge=100, le=60000)
    db_lock_timeout_ms: int = Field(default=2000, ge=50, le=30000)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    environment: Literal["development", "test"] = "development"

    @field_validator("database_url")
    @classmethod
    def validate_dsn_scheme(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value().strip()
        if not raw.startswith(("postgresql://", "postgres://")):
            raise ValueError("database_url must use postgresql:// or postgres:// scheme")
        return value

    @model_validator(mode="after")
    def validate_pool_bounds(self) -> "RuntimeConfig":
        if self.db_pool_min_size > self.db_pool_max_size:
            raise ValueError("db_pool_min_size cannot exceed db_pool_max_size")
        return self

    @classmethod
    def from_env(cls) -> "RuntimeConfig":
        """Load configuration strictly from environment variables (no insecure defaults)."""
        dsn = os.environ.get("UDAS_DATABASE_URL", "")
        if not dsn:
            raise ValueError("UDAS_DATABASE_URL environment variable is required")
        return cls(
            database_url=SecretStr(dsn),
            db_pool_min_size=int(os.environ.get("UDAS_DB_POOL_MIN_SIZE", "1")),
            db_pool_max_size=int(os.environ.get("UDAS_DB_POOL_MAX_SIZE", "5")),
            db_pool_timeout_seconds=float(
                os.environ.get("UDAS_DB_POOL_TIMEOUT_SECONDS", "2.0")
            ),
            db_connect_timeout_seconds=int(
                os.environ.get("UDAS_DB_CONNECT_TIMEOUT_SECONDS", "3")
            ),
            db_statement_timeout_ms=int(
                os.environ.get("UDAS_DB_STATEMENT_TIMEOUT_MS", "5000")
            ),
            db_lock_timeout_ms=int(os.environ.get("UDAS_DB_LOCK_TIMEOUT_MS", "2000")),
            log_level=os.environ.get("UDAS_LOG_LEVEL", "INFO"),  # type: ignore[arg-type]
            environment=os.environ.get("UDAS_ENVIRONMENT", "development"),  # type: ignore[arg-type]
        )
