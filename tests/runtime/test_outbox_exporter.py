"""Live PostgreSQL 17.12 tests for Phase 4C Workstream C (DEC-15 Audit Outbox Exporter).

Verifies:
- Concurrent 2-worker claiming & delivery (no double-claim, zero deadlocks).
- Duplicate delivery / idempotent sink keyed by `event_id`.
- Crash recovery after sink ack before DB ack (expired lease reclamation).
- Retry with bounded exponential backoff after transient failure.
- Permanent failure & atomic quarantine via `udas.exporter_quarantine_outbox`.
- Unauthorized exporter operations (no credentials/keys/apps access, no direct
  audit_events/audit_outbox DML, no direct audit_quarantine INSERT).
- Runtime login denied EXECUTE on `exporter_quarantine_outbox`.
- Tenant isolation under forced RLS.
- Transaction rollback atomicity on quarantine.
- Backlog & hard-limit capacity boundary metrics.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import threading
import uuid

import psycopg
from pydantic import SecretStr
import pytest

from udas.database.errors import PermissionDeniedError
from udas.database.pool import DatabasePool
from udas.database.tenant import tenant_transaction
from udas.runtime.config import RuntimeConfig
from udas.workers.outbox_exporter import (
    AuditOutboxExporter,
    ExporterConfig,
    OutboxMessage,
    SinkDeliveryResult,
)

EXP_PG_URL = os.environ.get("UDAS_TEST_EXP_PG_URL")
RT_PG_URL = os.environ.get("UDAS_TEST_PG_URL")
ADMIN_PG_URL = os.environ.get("UDAS_TEST_ADMIN_PG_URL")

TENANT_A = "11111111-1111-4111-8111-111111111111"
TENANT_B = "22222222-2222-4222-8222-222222222222"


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


def _seed_outbox_item(tenant_id: str) -> tuple[str, str]:
    assert ADMIN_PG_URL is not None
    ev_id = str(uuid.uuid4())
    ob_id = str(uuid.uuid4())
    canonical = json.dumps(
        {"event_id": ev_id, "event_type": "credential.expire", "tenant_id": tenant_id},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    p_dig = hashlib.sha256(canonical).digest()
    e_dig = hashlib.sha256(b"udas-audit-event-v1\x00" + canonical).digest()
    with psycopg.connect(ADMIN_PG_URL, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("SET session_replication_role = replica")
            cur.execute(
                "INSERT INTO udas.audit_events ("
                "tenant_id, event_id, event_class, event_type, actor_ref, operation_ref, "
                "target_metadata, payload_canonical, payload_digest, event_digest, created_at_ms"
                ") VALUES (%s::uuid, %s::uuid, 'A', 'credential.expire', 'test', %s, "
                "'{}'::jsonb, %s::bytea, %s::bytea, %s::bytea, "
                "(extract(epoch FROM clock_timestamp()) * 1000)::bigint)",
                (tenant_id, ev_id, f"dec15-test:{ev_id}", canonical, p_dig, e_dig),
            )
            cur.execute(
                "INSERT INTO udas.audit_outbox ("
                "tenant_id, outbox_id, audit_event_id, event_id, payload_canonical, payload_digest"
                ") VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::bytea, %s::bytea)",
                (tenant_id, ob_id, ev_id, ev_id, canonical, p_dig),
            )
            cur.execute(
                "INSERT INTO udas.audit_outbox_delivery (tenant_id, outbox_id, delivery_state) "
                "VALUES (%s::uuid, %s::uuid, 'pending')",
                (tenant_id, ob_id),
            )
            cur.execute("SET session_replication_role = origin")
    return ob_id, ev_id


def _cleanup_outbox(ob_ids: list[str], ev_ids: list[str]) -> None:
    if not ADMIN_PG_URL:
        return
    with psycopg.connect(ADMIN_PG_URL, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("SET session_replication_role = replica")
            for ob_id in ob_ids:
                cur.execute("DELETE FROM udas.audit_quarantine WHERE outbox_id = %s::uuid", (ob_id,))
                cur.execute("DELETE FROM udas.audit_outbox_delivery WHERE outbox_id = %s::uuid", (ob_id,))
                cur.execute("DELETE FROM udas.audit_outbox WHERE outbox_id = %s::uuid", (ob_id,))
            for ev_id in ev_ids:
                cur.execute("DELETE FROM udas.audit_events WHERE event_id = %s::uuid", (ev_id,))
            cur.execute("SET session_replication_role = origin")


class _IdempotentFakeSink:
    """TEST-ONLY independent sink (distinct from IRA) with event_id idempotency."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.received: dict[str, int] = {}
        self.modes: dict[str, str] = {}

    def set_mode(self, event_id: str, mode: str) -> None:
        with self._lock:
            self.modes[event_id] = mode

    def deliver(self, message: OutboxMessage) -> SinkDeliveryResult:
        with self._lock:
            mode = self.modes.get(message.event_id, "delivered")
            self.received[message.event_id] = self.received.get(message.event_id, 0) + 1
        if mode == "retryable":
            return SinkDeliveryResult(outcome="retryable_error", error_category="sink_timeout")
        if mode == "permanent":
            return SinkDeliveryResult(outcome="permanent_error", error_category="schema_rejected")
        return SinkDeliveryResult(outcome="delivered", sink_ack_ref=f"ack:{message.event_id}")


def test_exporter_config_validation() -> None:
    with pytest.raises(ValueError):
        ExporterConfig(worker_id="")
    with pytest.raises(ValueError):
        ExporterConfig(worker_id="w1", batch_size=0)
    with pytest.raises(ValueError):
        ExporterConfig(worker_id="w1", base_backoff_seconds=10, max_backoff_seconds=5)


@pytest.mark.skipif(
    not EXP_PG_URL or not RT_PG_URL or not ADMIN_PG_URL,
    reason="Live PG exporter/runtime/admin URLs not set",
)
def test_dec15_exporter_concurrency_recovery_quarantine_and_isolation() -> None:
    assert EXP_PG_URL is not None and RT_PG_URL is not None and ADMIN_PG_URL is not None
    # Seed dedicated items for Tenant A and Tenant B.
    ob_c1, ev_c1 = _seed_outbox_item(TENANT_A)
    ob_c2, ev_c2 = _seed_outbox_item(TENANT_A)
    ob_rt, ev_rt = _seed_outbox_item(TENANT_A)
    ob_pm, ev_pm = _seed_outbox_item(TENANT_A)
    ob_cr, ev_cr = _seed_outbox_item(TENANT_A)
    ob_rb, ev_rb = _seed_outbox_item(TENANT_A)
    ob_b1, ev_b1 = _seed_outbox_item(TENANT_B)
    all_obs = [ob_c1, ob_c2, ob_rt, ob_pm, ob_cr, ob_rb, ob_b1]
    all_evs = [ev_c1, ev_c2, ev_rt, ev_pm, ev_cr, ev_rb, ev_b1]

    exp_pool = DatabasePool(_cfg(EXP_PG_URL, max_size=4))
    rt_pool = DatabasePool(_cfg(RT_PG_URL, max_size=2))
    exp_pool.open()
    rt_pool.open()
    try:
        # 1. Unauthorized exporter operations MUST fail closed.
        for sql in (
            "SELECT * FROM udas.credentials LIMIT 1",
            "SELECT * FROM udas.key_registry LIMIT 1",
            "SELECT * FROM udas.applications LIMIT 1",
            f"UPDATE udas.audit_events SET actor_ref = 'bad' WHERE event_id = '{ev_c1}'::uuid",
            f"UPDATE udas.audit_outbox SET payload_canonical = decode('00','hex') WHERE outbox_id = '{ob_c1}'::uuid",
            f"INSERT INTO udas.audit_quarantine (tenant_id, id, outbox_id, reason_code, evidence_ref) "
            f"VALUES ('{TENANT_A}'::uuid, gen_random_uuid(), '{ob_c1}'::uuid, 'bad', 'bad')",
        ):
            with pytest.raises(PermissionDeniedError):
                with tenant_transaction(exp_pool, TENANT_A) as conn:
                    with conn.cursor() as cur:
                        cur.execute(sql)

        # Runtime role MUST NOT execute exporter_quarantine_outbox.
        with pytest.raises(PermissionDeniedError):
            with tenant_transaction(rt_pool, TENANT_A) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT udas.exporter_quarantine_outbox(%s::uuid, %s::uuid, 'w', 'bad', 'e', 'err')",
                        (ob_c1, str(uuid.uuid4())),
                    )

        # 2. Configure sink modes.
        sink = _IdempotentFakeSink()
        sink.set_mode(ev_rt, "retryable")
        sink.set_mode(ev_pm, "permanent")

        # 3. Pre-simulate crash after sink ack before DB ack for ob_cr:
        #    delivered to sink once, DB stuck in expired 'leased'.
        with psycopg.connect(ADMIN_PG_URL, autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE udas.audit_outbox_delivery "
                    "SET delivery_state = 'leased', attempt_count = 1, lease_owner = 'crashed-w', "
                    "    lease_until = clock_timestamp() - interval '10 seconds' "
                    "WHERE tenant_id = %s::uuid AND outbox_id = %s::uuid",
                    (TENANT_A, ob_cr),
                )
        sink.received[ev_cr] = 1  # already reached sink before crash

        # 4. Pre-lease ob_rb to test rollback atomicity of quarantine.
        with psycopg.connect(ADMIN_PG_URL, autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE udas.audit_outbox_delivery "
                    "SET delivery_state = 'leased', attempt_count = 1, lease_owner = 'rb-worker', "
                    "    lease_until = clock_timestamp() + interval '60 seconds' "
                    "WHERE tenant_id = %s::uuid AND outbox_id = %s::uuid",
                    (TENANT_A, ob_rb),
                )

        # 5. Rollback atomicity on quarantine.
        with pytest.raises(RuntimeError, match="force_rb"):
            with tenant_transaction(exp_pool, TENANT_A) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT udas.exporter_quarantine_outbox(%s::uuid, %s::uuid, 'rb-worker', 'rb_test', 'ev', 'err')",
                        (ob_rb, str(uuid.uuid4())),
                    )
                raise RuntimeError("force_rb")

        with psycopg.connect(ADMIN_PG_URL, autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT delivery_state FROM udas.audit_outbox_delivery WHERE outbox_id = %s::uuid",
                    (ob_rb,),
                )
                assert cur.fetchone()[0] == "leased"
                cur.execute(
                    "SELECT count(*) FROM udas.audit_quarantine WHERE outbox_id = %s::uuid",
                    (ob_rb,),
                )
                assert cur.fetchone()[0] == 0

        # 6. Backlog metrics & hard-limit boundary check.
        e1 = AuditOutboxExporter(
            exp_pool, sink, ExporterConfig(worker_id="exp-w1", batch_size=20, backlog_hard_limit=2)
        )
        e2 = AuditOutboxExporter(
            exp_pool, sink, ExporterConfig(worker_id="exp-w2", batch_size=20, backlog_hard_limit=2)
        )
        metrics_before = e1.backlog_metrics(TENANT_A)
        assert metrics_before.pending_count >= 4
        assert metrics_before.leased_count >= 2
        assert metrics_before.hard_limit_exceeded is True

        # 7. Concurrent 2-worker export on Tenant A.
        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(e1.export_once, TENANT_A)
            f2 = pool.submit(e2.export_once, TENANT_A)
            f1.result()
            f2.result()

        # Verify exact outcomes in PostgreSQL.
        with psycopg.connect(ADMIN_PG_URL, autocommit=True) as conn:
            with conn.cursor() as cur:
                # Normal items delivered once with ack ref.
                for oid, eid in ((ob_c1, ev_c1), (ob_c2, ev_c2)):
                    cur.execute(
                        "SELECT delivery_state, sink_ack_ref, attempt_count "
                        "FROM udas.audit_outbox_delivery WHERE outbox_id = %s::uuid",
                        (oid,),
                    )
                    st, ack, att = cur.fetchone()
                    assert st == "delivered"
                    assert ack == f"ack:{eid}"
                    assert att == 1

                # Crash-recovered item reclaimed & idempotently redelivered.
                cur.execute(
                    "SELECT delivery_state, sink_ack_ref, attempt_count "
                    "FROM udas.audit_outbox_delivery WHERE outbox_id = %s::uuid",
                    (ob_cr,),
                )
                st, ack, att = cur.fetchone()
                assert st == "delivered"
                assert ack == f"ack:{ev_cr}"
                assert att == 2
                assert sink.received[ev_cr] == 2  # initial pre-crash + idempotent recovery

                # Transient retry scheduled with backoff.
                cur.execute(
                    "SELECT delivery_state, last_error_category, next_attempt_at > clock_timestamp() "
                    "FROM udas.audit_outbox_delivery WHERE outbox_id = %s::uuid",
                    (ob_rt,),
                )
                st, cat, in_future = cur.fetchone()
                assert st == "pending"
                assert cat == "sink_timeout"
                assert in_future is True

                # Permanent failure atomically quarantined with exact 1 'open' row.
                cur.execute(
                    "SELECT delivery_state, last_error_category "
                    "FROM udas.audit_outbox_delivery WHERE outbox_id = %s::uuid",
                    (ob_pm,),
                )
                assert cur.fetchone() == ("quarantined", "schema_rejected")
                cur.execute(
                    "SELECT reason_code, remediation_status "
                    "FROM udas.audit_quarantine WHERE outbox_id = %s::uuid",
                    (ob_pm,),
                )
                assert cur.fetchall() == [("permanent_sink_rejection", "open")]

                # Tenant B item MUST remain untouched (pending, 0 attempts).
                cur.execute(
                    "SELECT delivery_state, attempt_count "
                    "FROM udas.audit_outbox_delivery WHERE outbox_id = %s::uuid",
                    (ob_b1,),
                )
                assert cur.fetchone() == ("pending", 0)
    finally:
        exp_pool.close()
        rt_pool.close()
        _cleanup_outbox(all_obs, all_evs)
