"""Live PostgreSQL 17.12 integration tests for UDAS M1.5-R1 runtime foundation.

Skipped automatically unless `UDAS_TEST_PG_URL` points to a least-privilege
runtime login connected to a migrated M1.5 PostgreSQL database.
"""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from udas.api.app import create_app
from udas.database.errors import PermissionDeniedError, PoolExhaustedError, TenantContextError
from udas.database.pool import DatabasePool
from udas.database.repository import RuntimeRepository
from udas.database.tenant import tenant_transaction
from udas.runtime.config import RuntimeConfig

PG_URL = os.environ.get("UDAS_TEST_PG_URL")
TENANT_A = "11111111-1111-4111-8111-111111111111"
TENANT_B = "22222222-2222-4222-8222-222222222222"

pytestmark = pytest.mark.skipif(not PG_URL, reason="UDAS_TEST_PG_URL not set")


def _cfg(min_size: int = 1, max_size: int = 3, pool_timeout: float = 2.0) -> RuntimeConfig:
    assert PG_URL is not None
    return RuntimeConfig(
        database_url=SecretStr(PG_URL),
        db_pool_min_size=min_size,
        db_pool_max_size=max_size,
        db_pool_timeout_seconds=pool_timeout,
        db_connect_timeout_seconds=3,
        db_statement_timeout_ms=3000,
        db_lock_timeout_ms=1500,
        environment="test",
    )


def test_readiness_endpoint_live_pg() -> None:
    app = create_app(_cfg())
    with TestClient(app) as client:
        r = client.get("/health/ready")
        assert r.status_code == 200
        assert r.json() == {"status": "ready", "database": "up"}


def test_rls_isolation_and_no_guc_leak() -> None:
    pool = DatabasePool(_cfg(min_size=1, max_size=1))
    pool.open()
    try:
        repo = RuntimeRepository(pool)
        ta = repo.get_current_tenant(TENANT_A)
        tb = repo.get_current_tenant(TENANT_B)
        assert ta is not None and ta.slug == "tenant-alpha"
        assert tb is not None and tb.slug == "tenant-beta"

        # After transaction commit, pooled connection must have zero tenant visibility
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM udas.tenants")
                assert cur.fetchone() == (0,)
            conn.rollback()
    finally:
        pool.close()


def test_missing_and_uppercase_tenant_context_rejected() -> None:
    pool = DatabasePool(_cfg())
    pool.open()
    try:
        repo = RuntimeRepository(pool)
        with pytest.raises(TenantContextError):
            repo.get_current_tenant("")
        with pytest.raises(TenantContextError):
            repo.get_current_tenant("11111111-1111-4111-8111-1111111111AA")
    finally:
        pool.close()


def test_transaction_rollback_resets_guc() -> None:
    pool = DatabasePool(_cfg(min_size=1, max_size=1))
    pool.open()
    try:
        with pytest.raises(RuntimeError, match="forced"):
            with tenant_transaction(pool, TENANT_A) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT slug FROM udas.tenants")
                    assert cur.fetchone() == ("tenant-alpha",)
                raise RuntimeError("forced")

        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM udas.tenants")
                assert cur.fetchone() == (0,)
            conn.rollback()
    finally:
        pool.close()


def test_runtime_permission_denied_on_direct_delete_and_control_proc() -> None:
    pool = DatabasePool(_cfg())
    pool.open()
    try:
        with pytest.raises(PermissionDeniedError):
            with tenant_transaction(pool, TENANT_A) as conn:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM udas.tenants WHERE id = %s::uuid", (TENANT_A,))

        with pytest.raises(PermissionDeniedError):
            with tenant_transaction(pool, TENANT_A) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT udas.s3_credential_expire("
                        "gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), "
                        "decode('00', 'hex'), decode(repeat('00', 32), 'hex'), "
                        "decode(repeat('00', 32), 'hex'), 'expired_natural', '{}'::jsonb, false"
                        ")"
                    )
    finally:
        pool.close()


def test_pool_exhaustion_raises_sanitized_error() -> None:
    pool = DatabasePool(_cfg(min_size=1, max_size=1, pool_timeout=0.3))
    pool.open()
    try:
        with pool.connection():
            with pytest.raises(PoolExhaustedError):
                with pool.connection():
                    pass
    finally:
        pool.close()


def test_pre_auth_resolver_unknown_returns_none() -> None:
    pool = DatabasePool(_cfg())
    pool.open()
    try:
        repo = RuntimeRepository(pool)
        assert repo.resolve_application_credential("nonexistent_key_000001") is None
    finally:
        pool.close()


def test_concurrent_runtime_reads_isolated() -> None:
    pool = DatabasePool(_cfg(min_size=1, max_size=4))
    pool.open()
    try:
        repo = RuntimeRepository(pool)

        def _fetch(tid: str) -> str:
            row = repo.get_current_tenant(tid)
            assert row is not None
            return row.slug

        targets = [TENANT_A, TENANT_B] * 6
        with ThreadPoolExecutor(max_workers=4) as ex:
            results = list(ex.map(_fetch, targets))
        assert results == ["tenant-alpha", "tenant-beta"] * 6
    finally:
        pool.close()
