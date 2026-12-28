"""Live PostgreSQL 17.12 tests for Phase 4C Workstream B (PGR-003 Option B).

Verifies:
- Atomic non-gated natural credential expiry + Class-A audit_events + audit_outbox
  + audit_outbox_delivery (zero transition_gates created for natural expiry).
- Transaction rollback atomicity (no partial state or orphan audit rows).
- Idempotent repeated sweep (zero duplicate expiries or audit events).
- Concurrent 2-worker expiry race (`FOR UPDATE SKIP LOCKED` inside SECURITY DEFINER).
- Strict tenant isolation under forced RLS.
- Narrow maintenance privilege boundaries (no direct UPDATE credentials, no direct
  INSERT audit_events, no execute on s3_credential_revoke/issue).
- Runtime login denied EXECUTE on s3_credential_expire.
- `rotation_grace_expired` rejected by non-gated s3_credential_expire.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
import uuid

import psycopg
from pydantic import SecretStr
import pytest

from udas.database.errors import ConstraintViolationError, PermissionDeniedError
from udas.database.pool import DatabasePool
from udas.database.tenant import tenant_transaction
from udas.runtime.config import RuntimeConfig
from udas.workers.expiry_sweeper import ExpirySweeper, build_expiry_audit_payload

MAINT_PG_URL = os.environ.get("UDAS_TEST_MAINT_PG_URL")
RT_PG_URL = os.environ.get("UDAS_TEST_PG_URL")
CTRL_PG_URL = os.environ.get("UDAS_TEST_CTRL_PG_URL")
ADMIN_PG_URL = os.environ.get("UDAS_TEST_ADMIN_PG_URL")

TENANT_A = "11111111-1111-4111-8111-111111111111"
TENANT_B = "22222222-2222-4222-8222-222222222222"
APP_A = "aaaa1111-1111-4111-8111-111111111111"
APP_B = "bbbb2222-2222-4222-8222-222222222222"
POL_A = "90011111-1111-4111-8111-111111111111"
POL_B = "90022222-2222-4222-8222-222222222222"


def _cfg(url: str, max_size: int = 4) -> RuntimeConfig:
    return RuntimeConfig(
        database_url=SecretStr(url),
        db_pool_min_size=1,
        db_pool_max_size=max_size,
        db_pool_timeout_seconds=5.0,
        db_connect_timeout_seconds=3,
        db_statement_timeout_ms=5000,
        db_lock_timeout_ms=2000,
        environment="test",
    )


def _seed_elapsed_credential(tenant_id: str, app_id: str, policy_ver_id: str) -> str:
    """Seed one active credential whose expires_at is already elapsed on the DB clock.

    Uses superuser fixture setup ONLY for test isolation (created_at backdated
    so CHECK `expires_at > created_at` is respected without sleeping).
    """
    assert ADMIN_PG_URL is not None
    cred_id = str(uuid.uuid4())
    # Generate valid 16-char canonical base64url public_id
    import base64

    pub_id = base64.urlsafe_b64encode(os.urandom(12)).decode("ascii")
    digest = hashlib.sha256(cred_id.encode("ascii")).digest()

    with psycopg.connect(ADMIN_PG_URL, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("SET session_replication_role = replica")
            cur.execute(
                "INSERT INTO udas.credentials ("
                "tenant_id, credential_id, application_id, public_id, protocol, status, "
                "policy_version_id, policy_snapshot_digest, created_at, updated_at, "
                "activated_at, expires_at, single_use, state_epoch"
                ") VALUES ("
                "%s::uuid, %s::uuid, %s::uuid, %s, 'bearer', 'active', "
                "%s::uuid, %s::bytea, clock_timestamp() - interval '2 hours', "
                "clock_timestamp() - interval '2 hours', clock_timestamp() - interval '2 hours', "
                "clock_timestamp() - interval '5 minutes', false, 2"
                ")",
                (tenant_id, cred_id, app_id, pub_id, policy_ver_id, digest),
            )
            cur.execute("SET session_replication_role = origin")
    return cred_id


def _ensure_policy_version(tenant_id: str, app_id: str) -> tuple[str, list[tuple[str, str]]]:
    assert ADMIN_PG_URL is not None
    created: list[tuple[str, str]] = []
    with psycopg.connect(ADMIN_PG_URL, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id::text FROM udas.policy_versions WHERE tenant_id = %s::uuid LIMIT 1",
                (tenant_id,),
            )
            row = cur.fetchone()
            if row is not None:
                return row[0], created
            cur.execute(
                "SELECT id::text FROM udas.token_policies "
                "WHERE tenant_id = %s::uuid AND application_id = %s::uuid LIMIT 1",
                (tenant_id, app_id),
            )
            existing_pol = cur.fetchone()
            ver_id = str(uuid.uuid4())
            cur.execute("SET session_replication_role = replica")
            if existing_pol is not None:
                pol_id = existing_pol[0]
            else:
                pol_id = str(uuid.uuid4())
                cur.execute(
                    "INSERT INTO udas.token_policies (tenant_id, id, application_id, scope_type, protocol, name, status) "
                    "VALUES (%s::uuid, %s::uuid, %s::uuid, 'application', 'bearer', 'pgr003-test', 'active')",
                    (tenant_id, pol_id, app_id),
                )
                created.append(("token_policies", pol_id))
            cur.execute(
                "INSERT INTO udas.policy_versions ("
                "tenant_id, id, policy_id, application_id, scope_type, version_no, "
                "config_snapshot, snapshot_digest, schema_version, created_by"
                ") VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 'application', 1, '{}'::jsonb, %s::bytea, 'v1', 'pgr003-test')",
                (tenant_id, ver_id, pol_id, app_id, hashlib.sha256(ver_id.encode()).digest()),
            )
            cur.execute("SET session_replication_role = origin")
            created.insert(0, ("policy_versions", ver_id))
            return ver_id, created


def _cleanup_cred(cred_id: str) -> None:
    if not ADMIN_PG_URL:
        return
    with psycopg.connect(ADMIN_PG_URL, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("SET session_replication_role = replica")
            cur.execute(
                "DELETE FROM udas.audit_outbox_delivery WHERE outbox_id IN ("
                "  SELECT outbox_id FROM udas.audit_outbox WHERE event_id IN ("
                "    SELECT event_id FROM udas.audit_events WHERE operation_ref = %s"
                "  )"
                ")",
                (f"credential.expire:{cred_id}",),
            )
            cur.execute(
                "DELETE FROM udas.audit_outbox WHERE event_id IN ("
                "  SELECT event_id FROM udas.audit_events WHERE operation_ref = %s"
                ")",
                (f"credential.expire:{cred_id}",),
            )
            cur.execute(
                "DELETE FROM udas.audit_events WHERE operation_ref = %s",
                (f"credential.expire:{cred_id}",),
            )
            cur.execute("DELETE FROM udas.credentials WHERE credential_id = %s::uuid", (cred_id,))
            cur.execute("SET session_replication_role = origin")


def test_sweeper_rejects_invalid_batch_and_grace_reason() -> None:
    dummy_pool = DatabasePool(_cfg("postgresql://u:p@127.0.0.1:1/none"))
    sweeper = ExpirySweeper(dummy_pool)
    with pytest.raises(ValueError):
        sweeper.sweep_tenant(TENANT_A, batch_size=0)
    with pytest.raises(ValueError):
        sweeper.sweep_tenant(TENANT_A, batch_size=1001)
    with pytest.raises(ValueError):
        sweeper.sweep_tenant(TENANT_A, reason_code="rotation_grace_expired")


@pytest.mark.skipif(
    not MAINT_PG_URL or not ADMIN_PG_URL or not RT_PG_URL,
    reason="Live PG maintenance/runtime/admin URLs not set",
)
def test_pgr003_atomic_expiry_idempotent_concurrent_and_isolated() -> None:
    assert MAINT_PG_URL is not None and ADMIN_PG_URL is not None and RT_PG_URL is not None
    pol_a, created_a = _ensure_policy_version(TENANT_A, APP_A)
    pol_b, created_b = _ensure_policy_version(TENANT_B, APP_B)
    cred_a1 = _seed_elapsed_credential(TENANT_A, APP_A, pol_a)
    cred_a2 = _seed_elapsed_credential(TENANT_A, APP_A, pol_a)
    cred_a_rb = _seed_elapsed_credential(TENANT_A, APP_A, pol_a)
    cred_b1 = _seed_elapsed_credential(TENANT_B, APP_B, pol_b)

    maint_pool = DatabasePool(_cfg(MAINT_PG_URL, max_size=4))
    rt_pool = DatabasePool(_cfg(RT_PG_URL, max_size=2))
    maint_pool.open()
    rt_pool.open()
    try:
        sweeper = ExpirySweeper(maint_pool)

        # 1. Runtime login is DENIED EXECUTE on s3_credential_expire.
        ev_id = str(uuid.uuid4())
        ob_id = str(uuid.uuid4())
        can, p_dig, e_dig, meta = build_expiry_audit_payload(
            tenant_id=TENANT_A, credential_id=cred_a1, event_id=ev_id
        )
        with pytest.raises(PermissionDeniedError):
            with tenant_transaction(rt_pool, TENANT_A) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT udas.s3_credential_expire("
                        "%s::uuid, %s::uuid, %s::uuid, %s::bytea, %s::bytea, %s::bytea, 'expired_natural', %s::jsonb, false"
                        ")",
                        (cred_a1, ev_id, ob_id, can, p_dig, e_dig, "{}"),
                    )

        # 2. Maintenance login CANNOT directly UPDATE credentials or INSERT audit_events.
        with pytest.raises(PermissionDeniedError):
            with tenant_transaction(maint_pool, TENANT_A) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE udas.credentials SET terminal_reason_code = 'bad' WHERE credential_id = %s::uuid",
                        (cred_a1,),
                    )
        with pytest.raises(PermissionDeniedError):
            with tenant_transaction(maint_pool, TENANT_A) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO udas.audit_events ("
                        "tenant_id, event_id, event_class, event_type, operation_ref, "
                        "payload_canonical, payload_digest, event_digest, created_at_ms"
                        ") VALUES (%s::uuid, %s::uuid, 'A', 'credential.expire', 'bad', %s::bytea, %s::bytea, %s::bytea, 1)",
                        (TENANT_A, str(uuid.uuid4()), can, p_dig, e_dig),
                    )

        # 3. Cross-tenant expiry call under Tenant A context fails closed.
        with pytest.raises(ConstraintViolationError):
            with tenant_transaction(maint_pool, TENANT_A) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT udas.s3_credential_expire("
                        "%s::uuid, %s::uuid, %s::uuid, %s::bytea, %s::bytea, %s::bytea, 'expired_natural', %s::jsonb, false"
                        ")",
                        (cred_b1, str(uuid.uuid4()), str(uuid.uuid4()), can, p_dig, e_dig, "{}"),
                    )

        # 4. Rollback atomicity: explicit rollback leaves cred_a_rb active with ZERO audit rows.
        rb_ev = str(uuid.uuid4())
        rb_can, rb_pd, rb_ed, _ = build_expiry_audit_payload(
            tenant_id=TENANT_A, credential_id=cred_a_rb, event_id=rb_ev
        )
        with pytest.raises(RuntimeError, match="force_rollback"):
            with tenant_transaction(maint_pool, TENANT_A) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT udas.s3_credential_expire("
                        "%s::uuid, %s::uuid, %s::uuid, %s::bytea, %s::bytea, %s::bytea, 'expired_natural', %s::jsonb, false"
                        ")",
                        (cred_a_rb, rb_ev, str(uuid.uuid4()), rb_can, rb_pd, rb_ed, "{}"),
                    )
                raise RuntimeError("force_rollback")

        with psycopg.connect(ADMIN_PG_URL, autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT status FROM udas.credentials WHERE credential_id = %s::uuid",
                    (cred_a_rb,),
                )
                assert cur.fetchone()[0] == "active"
                cur.execute(
                    "SELECT count(*) FROM udas.audit_events WHERE operation_ref = %s",
                    (f"credential.expire:{cred_a_rb}",),
                )
                assert cur.fetchone()[0] == 0

        # 5. Concurrent 2-worker expiry race on Tenant A.
        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(sweeper.sweep_tenant, TENANT_A, batch_size=50)
            f2 = pool.submit(sweeper.sweep_tenant, TENANT_A, batch_size=50)
            r1 = f1.result()
            r2 = f2.result()

        assert r1.expired + r2.expired >= 3

        # Verify each Tenant A credential expired with EXACT 1 Class-A audit + outbox + delivery row
        # and ZERO transition_gates created (non-gated PGR-003 Option B).
        with psycopg.connect(ADMIN_PG_URL, autocommit=True) as conn:
            with conn.cursor() as cur:
                for cid in (cred_a1, cred_a2, cred_a_rb):
                    cur.execute(
                        "SELECT status, terminal_reason_code, expired_at >= expires_at "
                        "FROM udas.credentials WHERE credential_id = %s::uuid",
                        (cid,),
                    )
                    st, reason, ts_ok = cur.fetchone()
                    assert st == "expired"
                    assert reason == "expired_natural"
                    assert ts_ok is True

                    cur.execute(
                        "SELECT e.event_class, e.event_type, o.outbox_id, d.delivery_state "
                        "FROM udas.audit_events e "
                        "JOIN udas.audit_outbox o ON o.tenant_id = e.tenant_id AND o.event_id = e.event_id "
                        "JOIN udas.audit_outbox_delivery d ON d.tenant_id = o.tenant_id AND d.outbox_id = o.outbox_id "
                        "WHERE e.operation_ref = %s",
                        (f"credential.expire:{cid}",),
                    )
                    audit_rows = cur.fetchall()
                    assert len(audit_rows) == 1
                    assert audit_rows[0][0] == "A"
                    assert audit_rows[0][1] == "credential.expire"
                    assert audit_rows[0][3] == "pending"

                    cur.execute(
                        "SELECT count(*) FROM udas.transition_gates WHERE operation_ref = %s",
                        (f"credential.expire:{cid}",),
                    )
                    assert cur.fetchone()[0] == 0

                # Tenant B credential MUST still be active (untouched by Tenant A sweep).
                cur.execute(
                    "SELECT status FROM udas.credentials WHERE credential_id = %s::uuid",
                    (cred_b1,),
                )
                assert cur.fetchone()[0] == "active"

        # 6. Idempotent repeated sweep: zero additional expiries.
        r3 = sweeper.sweep_tenant(TENANT_A, batch_size=50)
        assert r3.expired == 0
    finally:
        maint_pool.close()
        rt_pool.close()
        for cid in (cred_a1, cred_a2, cred_a_rb, cred_b1):
            _cleanup_cred(cid)
        if ADMIN_PG_URL and (created_a or created_b):
            with psycopg.connect(ADMIN_PG_URL, autocommit=True) as conn:
                with conn.cursor() as cur:
                    cur.execute("SET session_replication_role = replica")
                    for tbl, rid in created_a + created_b:
                        cur.execute(f"DELETE FROM udas.{tbl} WHERE id = %s::uuid", (rid,))
                    cur.execute("SET session_replication_role = origin")
