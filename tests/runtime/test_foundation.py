"""Unit tests for the UDAS M1.5-R1 runtime foundation (no external DB required)."""

from __future__ import annotations

import json
import logging

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from udas.api.app import create_app
from udas.database.errors import (
    DatabaseUnavailableError,
    TenantContextError,
)
from udas.database.tenant import validate_canonical_tenant_id
from udas.infrastructure.correlation import normalize_or_generate_correlation_id
from udas.infrastructure.logging import JsonRedactingFormatter, redact_string, redact_value
from udas.runtime.config import RuntimeConfig


def _bad_db_config() -> RuntimeConfig:
    return RuntimeConfig(
        database_url=SecretStr("postgresql://udas_rt:dummy_pass@127.0.0.1:1/udas_none"),
        db_pool_min_size=1,
        db_pool_max_size=2,
        db_pool_timeout_seconds=0.3,
        db_connect_timeout_seconds=1,
        environment="test",
    )


def test_config_rejects_missing_env_dsn(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("UDAS_DATABASE_URL", raising=False)
    with pytest.raises(ValueError, match="UDAS_DATABASE_URL"):
        RuntimeConfig.from_env()


def test_config_rejects_non_postgres_scheme() -> None:
    with pytest.raises(ValueError, match="postgresql://"):
        RuntimeConfig(database_url=SecretStr("sqlite:///local.db"))


def test_config_rejects_invalid_pool_bounds() -> None:
    with pytest.raises(ValueError, match="db_pool_min_size"):
        RuntimeConfig(
            database_url=SecretStr("postgresql://u:p@127.0.0.1:5432/db"),
            db_pool_min_size=5,
            db_pool_max_size=2,
        )


def test_config_repr_hides_database_url() -> None:
    cfg = _bad_db_config()
    assert "dummy_pass" not in repr(cfg)


def test_log_redaction_scrubs_secrets_tokens_and_dsn() -> None:
    raw_token = "udas_b1_ABCDEFGHIJKLMNOP_1234567890abcdefghij"
    msg = f"failed for {raw_token} on postgresql://svc:supersecret@db:5432/app"
    scrubbed = redact_string(msg)
    assert raw_token not in scrubbed
    assert "supersecret" not in scrubbed
    assert "[REDACTED]" in scrubbed

    nested = redact_value({"password": "abc", "nested": {"api_key": "xyz", "ok": "visible"}})
    assert nested == {"password": "[REDACTED]", "nested": {"api_key": "[REDACTED]", "ok": "visible"}}

    fmt = JsonRedactingFormatter()
    rec = logging.LogRecord("udas.test", logging.INFO, __file__, 1, msg, (), None)
    parsed = json.loads(fmt.format(rec))
    assert "supersecret" not in parsed["message"]
    assert raw_token not in parsed["message"]


def test_correlation_id_validation() -> None:
    assert normalize_or_generate_correlation_id("req-123_abc.4") == "req-123_abc.4"
    generated = normalize_or_generate_correlation_id("bad id with spaces; DROP TABLE")
    assert generated != "bad id with spaces; DROP TABLE"
    assert len(generated) == 36


@pytest.mark.parametrize(
    "bad_tenant",
    [
        None,
        "",
        "not-a-uuid",
        "11111111-1111-4111-8111-1111111111AA",
        "11111111111141118111111111111111",
    ],
)
def test_validate_canonical_tenant_id_fails_closed(bad_tenant: str | None) -> None:
    with pytest.raises(TenantContextError):
        validate_canonical_tenant_id(bad_tenant)


def test_app_lifespan_liveness_readiness_db_outage() -> None:
    app = create_app(_bad_db_config())
    with TestClient(app) as client:
        live = client.get("/health/live", headers={"X-Request-ID": "cid-live-1"})
        assert live.status_code == 200
        assert live.json() == {"status": "alive"}
        assert live.headers["X-Request-ID"] == "cid-live-1"

        ready = client.get("/health/ready")
        assert ready.status_code == 503
        body = ready.json()
        assert body == {"status": "not_ready", "database": "unavailable"}
        assert "dummy_pass" not in ready.text
        assert "127.0.0.1" not in ready.text


def test_error_handler_sanitizes_database_and_unexpected_errors() -> None:
    app = create_app(_bad_db_config())

    @app.get("/_test/db-err")
    async def _db_err() -> None:
        raise DatabaseUnavailableError()

    @app.get("/_test/boom")
    async def _boom() -> None:
        raise RuntimeError("secret-sql-SELECT * FROM tenants")

    with TestClient(app, raise_server_exceptions=False) as client:
        r1 = client.get("/_test/db-err")
        assert r1.status_code == 503
        assert r1.json()["error"]["code"] == "database_unavailable"
        assert "correlation_id" in r1.json()

        r2 = client.get("/_test/boom")
        assert r2.status_code == 500
        assert r2.json()["error"]["code"] == "internal_error"
        assert "secret-sql" not in r2.text
