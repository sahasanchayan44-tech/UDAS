"""Dedicated DEC-15 asynchronous Class-A audit outbox exporter.

Security & architectural invariants:
- Distinct from the Independent Recovery Authority (IRA); exported audit/outbox
  records can NEVER authorize restore or substitute for IRA receipts (DEC-15).
- Runs strictly under `udas_exporter_grp`:
    * `SELECT` on immutable `audit_events` / `audit_outbox` + delivery metadata.
    * `UPDATE` ONLY on `audit_outbox_delivery`.
    * Poison-message quarantine ONLY via `udas.exporter_quarantine_outbox(...)`.
    * Zero access to credentials, verifier hashes, keys, applications, or policies.
- At-least-once delivery with stable `event_id` idempotency key and SHA-256 `payload_digest`.
- Safe concurrent worker claiming using `FOR UPDATE SKIP LOCKED` on due `pending`
  rows and expired `leased` rows (crash recovery).
- External sink delivery ALWAYS executes outside PostgreSQL row locks.
- Bounded retries with exponential backoff (jittered) and deterministic quarantine
  for permanent errors or exhausted retry budgets.
- Capacity / backlog monitoring via read-only `backlog_metrics()`.
"""

from __future__ import annotations

import logging
import random
import re
import uuid
from dataclasses import dataclass
from typing import Protocol

from udas.database.pool import DatabasePool
from udas.database.tenant import tenant_transaction

logger = logging.getLogger("udas.workers.outbox_exporter")

_ERR_CATEGORY_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def _sanitize_error_category(value: str) -> str:
    if _ERR_CATEGORY_RE.fullmatch(value):
        return value
    return "sink_delivery_error"


@dataclass(frozen=True, slots=True)
class OutboxMessage:
    tenant_id: str
    outbox_id: str
    event_id: str
    payload_canonical: bytes
    payload_digest: bytes
    attempt_count: int


@dataclass(frozen=True, slots=True)
class SinkDeliveryResult:
    outcome: str  # "delivered" | "retryable_error" | "permanent_error"
    sink_ack_ref: str | None = None
    error_category: str | None = None


class AuditSinkPort(Protocol):
    """Independent external audit sink interface (DISTINCT from IRA)."""

    def deliver(self, message: OutboxMessage) -> SinkDeliveryResult:
        """Deliver one immutable audit event idempotently keyed by `message.event_id`."""


@dataclass(frozen=True, slots=True)
class ExporterConfig:
    """Explicit exporter tuning parameters (caller-supplied; no silent prod policy)."""

    worker_id: str
    batch_size: int = 50
    lease_seconds: int = 30
    max_attempts: int = 5
    base_backoff_seconds: float = 2.0
    max_backoff_seconds: float = 300.0
    backlog_hard_limit: int = 10000

    def __post_init__(self) -> None:
        if not self.worker_id or len(self.worker_id) > 128:
            raise ValueError("worker_id must be 1..128 characters")
        if self.batch_size < 1 or self.batch_size > 1000:
            raise ValueError("batch_size must be 1..1000")
        if self.lease_seconds < 1:
            raise ValueError("lease_seconds must be >= 1")
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        if self.base_backoff_seconds <= 0 or self.max_backoff_seconds < self.base_backoff_seconds:
            raise ValueError("invalid backoff bounds")
        if self.backlog_hard_limit < 1:
            raise ValueError("backlog_hard_limit must be >= 1")


@dataclass(frozen=True, slots=True)
class ExportBatchResult:
    tenant_id: str
    claimed: int
    delivered: int
    retried: int
    quarantined: int


@dataclass(frozen=True, slots=True)
class BacklogMetrics:
    tenant_id: str
    pending_count: int
    leased_count: int
    quarantined_count: int
    oldest_pending_age_seconds: float
    hard_limit: int
    hard_limit_exceeded: bool


class AuditOutboxExporter:
    """At-least-once concurrent outbox exporter with lease recovery and quarantine."""

    def __init__(
        self,
        exporter_pool: DatabasePool,
        sink: AuditSinkPort,
        config: ExporterConfig,
    ) -> None:
        self._pool = exporter_pool
        self._sink = sink
        self._cfg = config

    def _backoff_seconds(self, attempt_count: int) -> float:
        raw = min(
            self._cfg.max_backoff_seconds,
            self._cfg.base_backoff_seconds * (2 ** max(0, attempt_count - 1)),
        )
        # Bounded jitter (0.5x..1.0x) avoids retry storms without exceeding cap.
        return raw * (0.5 + 0.5 * random.random())

    def claim_batch(self, tenant_id: str) -> list[OutboxMessage]:
        """Atomically claim due `pending` or expired-`leased` outbox items."""
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "WITH candidates AS ("
                    "  SELECT d.tenant_id, d.outbox_id "
                    "  FROM udas.audit_outbox_delivery d "
                    "  WHERE d.tenant_id = %s::uuid "
                    "    AND ("
                    "      (d.delivery_state = 'pending' "
                    "       AND (d.next_attempt_at IS NULL OR d.next_attempt_at <= clock_timestamp())) "
                    "      OR (d.delivery_state = 'leased' AND d.lease_until <= clock_timestamp()) "
                    "    ) "
                    "  ORDER BY COALESCE(d.next_attempt_at, d.updated_at) ASC, d.outbox_id ASC "
                    "  FOR UPDATE SKIP LOCKED "
                    "  LIMIT %s"
                    ") "
                    "UPDATE udas.audit_outbox_delivery d "
                    "SET delivery_state = 'leased', "
                    "    attempt_count = d.attempt_count + 1, "
                    "    lease_owner = %s, "
                    "    lease_until = clock_timestamp() + (%s * interval '1 second'), "
                    "    updated_at = clock_timestamp() "
                    "FROM candidates c, udas.audit_outbox o "
                    "WHERE d.tenant_id = c.tenant_id AND d.outbox_id = c.outbox_id "
                    "  AND o.tenant_id = d.tenant_id AND o.outbox_id = d.outbox_id "
                    "RETURNING d.tenant_id::text, d.outbox_id::text, o.event_id::text, "
                    "          o.payload_canonical, o.payload_digest, d.attempt_count",
                    (tenant_id, self._cfg.batch_size, self._cfg.worker_id, self._cfg.lease_seconds),
                )
                rows = cur.fetchall()
        return [
            OutboxMessage(
                tenant_id=r[0],
                outbox_id=r[1],
                event_id=r[2],
                payload_canonical=bytes(r[3]),
                payload_digest=bytes(r[4]),
                attempt_count=int(r[5]),
            )
            for r in rows
        ]

    def _mark_delivered(self, message: OutboxMessage, sink_ack_ref: str) -> bool:
        with tenant_transaction(self._pool, message.tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE udas.audit_outbox_delivery "
                    "SET delivery_state = 'delivered', "
                    "    sink_ack_ref = %s, "
                    "    lease_owner = NULL, "
                    "    lease_until = NULL, "
                    "    next_attempt_at = NULL, "
                    "    last_error_category = NULL, "
                    "    updated_at = clock_timestamp() "
                    "WHERE tenant_id = %s::uuid AND outbox_id = %s::uuid "
                    "  AND delivery_state = 'leased' AND lease_owner = %s",
                    (sink_ack_ref[:256], message.tenant_id, message.outbox_id, self._cfg.worker_id),
                )
                return cur.rowcount == 1

    def _schedule_retry(self, message: OutboxMessage, error_category: str) -> bool:
        delay = self._backoff_seconds(message.attempt_count)
        safe_cat = _sanitize_error_category(error_category)
        with tenant_transaction(self._pool, message.tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE udas.audit_outbox_delivery "
                    "SET delivery_state = 'pending', "
                    "    lease_owner = NULL, "
                    "    lease_until = NULL, "
                    "    next_attempt_at = clock_timestamp() + (%s * interval '1 second'), "
                    "    last_error_category = %s, "
                    "    updated_at = clock_timestamp() "
                    "WHERE tenant_id = %s::uuid AND outbox_id = %s::uuid "
                    "  AND delivery_state = 'leased' AND lease_owner = %s",
                    (delay, safe_cat, message.tenant_id, message.outbox_id, self._cfg.worker_id),
                )
                return cur.rowcount == 1

    def _quarantine(self, message: OutboxMessage, reason_code: str, error_category: str) -> None:
        safe_reason = _sanitize_error_category(reason_code)
        safe_cat = _sanitize_error_category(error_category)
        quarantine_id = str(uuid.uuid4())
        evidence_ref = f"outbox:{message.outbox_id}:attempt:{message.attempt_count}"
        with tenant_transaction(self._pool, message.tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT udas.exporter_quarantine_outbox(%s::uuid, %s::uuid, %s, %s, %s, %s)",
                    (
                        message.outbox_id,
                        quarantine_id,
                        self._cfg.worker_id,
                        safe_reason,
                        evidence_ref,
                        safe_cat,
                    ),
                )

    def export_once(self, tenant_id: str) -> ExportBatchResult:
        """Claim one batch and deliver each item OUTSIDE PostgreSQL row locks."""
        claimed = self.claim_batch(tenant_id)
        delivered = 0
        retried = 0
        quarantined = 0

        for msg in claimed:
            try:
                result = self._sink.deliver(msg)
            except Exception:
                result = SinkDeliveryResult(
                    outcome="retryable_error",
                    error_category="sink_exception",
                )

            if result.outcome == "delivered" and result.sink_ack_ref:
                if self._mark_delivered(msg, result.sink_ack_ref):
                    delivered += 1
            elif result.outcome == "permanent_error":
                self._quarantine(
                    msg,
                    reason_code="permanent_sink_rejection",
                    error_category=result.error_category or "permanent_error",
                )
                quarantined += 1
            else:
                err_cat = result.error_category or "retryable_error"
                if msg.attempt_count >= self._cfg.max_attempts:
                    self._quarantine(
                        msg,
                        reason_code="retry_budget_exhausted",
                        error_category=err_cat,
                    )
                    quarantined += 1
                else:
                    if self._schedule_retry(msg, err_cat):
                        retried += 1

        logger.info(
            "outbox export batch completed",
            extra={
                "fields": {
                    "tenant_id": tenant_id,
                    "claimed": len(claimed),
                    "delivered": delivered,
                    "retried": retried,
                    "quarantined": quarantined,
                }
            },
        )
        return ExportBatchResult(
            tenant_id=tenant_id,
            claimed=len(claimed),
            delivered=delivered,
            retried=retried,
            quarantined=quarantined,
        )

    def backlog_metrics(self, tenant_id: str) -> BacklogMetrics:
        """Read-only capacity & lag snapshot under forced tenant RLS."""
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT "
                    "  count(*) FILTER (WHERE d.delivery_state = 'pending'), "
                    "  count(*) FILTER (WHERE d.delivery_state = 'leased'), "
                    "  count(*) FILTER (WHERE d.delivery_state = 'quarantined'), "
                    "  COALESCE(EXTRACT(EPOCH FROM (clock_timestamp() - MIN(o.created_at) "
                    "    FILTER (WHERE d.delivery_state IN ('pending', 'leased')))), 0) "
                    "FROM udas.audit_outbox_delivery d "
                    "JOIN udas.audit_outbox o "
                    "  ON o.tenant_id = d.tenant_id AND o.outbox_id = d.outbox_id "
                    "WHERE d.tenant_id = %s::uuid",
                    (tenant_id,),
                )
                row = cur.fetchone()
        pending = int(row[0])
        leased = int(row[1])
        quarantined = int(row[2])
        oldest_age = float(row[3])
        return BacklogMetrics(
            tenant_id=tenant_id,
            pending_count=pending,
            leased_count=leased,
            quarantined_count=quarantined,
            oldest_pending_age_seconds=oldest_age,
            hard_limit=self._cfg.backlog_hard_limit,
            hard_limit_exceeded=(pending + leased) >= self._cfg.backlog_hard_limit,
        )
