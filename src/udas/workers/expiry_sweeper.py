"""Dedicated PGR-003 Option B natural credential expiry sweeper.

Security & correctness invariants:
- Non-gated natural expiry only (excludes rotation grace-mode rows, which remain
  strictly gated by `credential.rotation_grace_expire`).
- Uses PostgreSQL-authoritative clock (`clock_timestamp()`). Sweeper delay NEVER
  extends credential validity because verification enforces `now >= expires_at`.
- Calls `udas.s3_credential_expire(...)` under dedicated `udas_maintenance_grp`
  membership; zero direct table DML from Python.
- Uses `FOR UPDATE SKIP LOCKED` per candidate row so concurrent workers never
  double-expire the same credential or block on each other.
- Emits deterministic Class-A audit/outbox payloads (`payload_canonical`,
  SHA-256 `payload_digest`, and domain-separated `event_digest`) atomically
  inside the same PostgreSQL transaction as the credential expiry update.
- Zero plaintext tokens, verifier hashes, or raw key material handled or logged.
- Ordinary Class-A audit/outbox != IRA acknowledgement (DEC-15).
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from dataclasses import dataclass

from udas.database.pool import DatabasePool
from udas.database.tenant import tenant_transaction

logger = logging.getLogger("udas.workers.expiry_sweeper")

_EXPIRY_REASON_DEFAULT = "expired_natural"
_EVENT_DIGEST_DOMAIN = b"udas-audit-event-v1\x00"


@dataclass(frozen=True, slots=True)
class SweepResult:
    tenant_id: str
    scanned: int
    expired: int
    skipped_ineligible: int


def build_expiry_audit_payload(
    *,
    tenant_id: str,
    credential_id: str,
    event_id: str,
    reason_code: str = _EXPIRY_REASON_DEFAULT,
) -> tuple[bytes, bytes, bytes, dict[str, str]]:
    """Build canonical Class-A audit payload, payload_digest, and event_digest."""
    target_metadata = {
        "credential_id": credential_id,
        "reason_code": reason_code,
    }
    payload_obj = {
        "event_class": "A",
        "event_id": event_id,
        "event_type": "credential.expire",
        "tenant_id": tenant_id,
        "target_metadata": target_metadata,
    }
    canonical = json.dumps(payload_obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_digest = hashlib.sha256(canonical).digest()
    event_digest = hashlib.sha256(_EVENT_DIGEST_DOMAIN + canonical).digest()
    return canonical, payload_digest, event_digest, target_metadata


class ExpirySweeper:
    """Per-tenant bounded natural credential expiry sweeper."""

    def __init__(self, maintenance_pool: DatabasePool) -> None:
        self._pool = maintenance_pool

    def sweep_tenant(
        self,
        tenant_id: str,
        *,
        batch_size: int = 100,
        reason_code: str = _EXPIRY_REASON_DEFAULT,
    ) -> SweepResult:
        """Expire up to `batch_size` naturally elapsed credentials for one tenant.

        Runs each candidate inside its own bounded transaction using
        `FOR UPDATE SKIP LOCKED` so concurrent workers safely partition work
        and one ineligible/raced row never rolls back unrelated expiries.
        """
        if batch_size < 1 or batch_size > 1000:
            raise ValueError("batch_size must be between 1 and 1000")
        if reason_code == "rotation_grace_expired":
            raise ValueError("rotation_grace_expired is restricted to gated grace expiry")

        # Step 1: Discover candidate IDs under forced RLS (read-only snapshot).
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT credential_id::text "
                    "FROM udas.credentials "
                    "WHERE tenant_id = %s::uuid "
                    "  AND status IN ('active', 'suspended') "
                    "  AND rotation_grace_deadline_at IS NULL "
                    "  AND expires_at IS NOT NULL "
                    "  AND expires_at <= clock_timestamp() "
                    "ORDER BY expires_at ASC, credential_id ASC "
                    "LIMIT %s",
                    (tenant_id, batch_size),
                )
                candidates = [row[0] for row in cur.fetchall()]

        expired = 0
        skipped = 0

        # Step 2: Lock & expire each candidate atomically with Class-A audit/outbox.
        for cred_id in candidates:
            event_id = str(uuid.uuid4())
            outbox_id = str(uuid.uuid4())
            canonical, payload_digest, event_digest, target_metadata = build_expiry_audit_payload(
                tenant_id=tenant_id,
                credential_id=cred_id,
                event_id=event_id,
                reason_code=reason_code,
            )
            with tenant_transaction(self._pool, tenant_id) as conn:
                with conn.cursor() as cur:
                    # Non-blocking FOR UPDATE SKIP LOCKED executes inside the
                    # SECURITY DEFINER procedure owned by udas_maintenance_owner,
                    # so udas_maintenance_grp needs zero direct UPDATE privilege.
                    cur.execute(
                        "SELECT udas.s3_credential_expire("
                        "%s::uuid, %s::uuid, %s::uuid, %s::bytea, %s::bytea, %s::bytea, %s, %s::jsonb, true"
                        ")",
                        (
                            cred_id,
                            event_id,
                            outbox_id,
                            canonical,
                            payload_digest,
                            event_digest,
                            reason_code,
                            json.dumps(target_metadata),
                        ),
                    )
                    row = cur.fetchone()
                    if row is None or row[0] is None:
                        skipped += 1
                    else:
                        expired += 1

        logger.info(
            "expiry sweep completed",
            extra={
                "fields": {
                    "tenant_id": tenant_id,
                    "scanned": len(candidates),
                    "expired": expired,
                    "skipped": skipped,
                }
            },
        )
        return SweepResult(
            tenant_id=tenant_id,
            scanned=len(candidates),
            expired=expired,
            skipped_ineligible=skipped,
        )
