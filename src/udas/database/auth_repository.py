"""PostgreSQL-backed authentication repository for UDAS M1.5-R2.

Uses ONLY approved read queries under forced RLS and allowlisted
`SECURITY DEFINER` runtime procedures (`runtime_gate_*`, `s3_credential_issue`,
`s3_credential_consume`). Zero direct DML on tenant tables.

NOTE: External IRA (S2/S4/S5) receipts are injected via `RecoveryReceiptPort`.
No built-in IRA stub or local cryptographic fallback exists here (M1.6 scope).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Protocol
from uuid import UUID, uuid4

from udas.crypto.key_provider import KeyPurpose, KeyState, KeyVersion

from .pool import DatabasePool
from .tenant import tenant_transaction


@dataclass(frozen=True, slots=True)
class KeyRegistryRecord:
    tenant_id: str
    key_id: str
    scope_id: str
    purpose: KeyPurpose
    state: KeyState
    provider_ref: str
    native_version: str
    registry_epoch: int

    def to_key_version(self) -> KeyVersion:
        return KeyVersion(
            key_id=UUID(self.key_id),
            purpose=self.purpose,
            state=self.state,
            provider_ref=self.provider_ref,
            native_version=self.native_version,
        )


@dataclass(frozen=True, slots=True)
class VerificationLookup:
    credential_id: str
    tenant_id: str
    application_id: str
    public_id: str
    status: str
    expires_at: datetime | None
    rotation_grace_deadline_at: datetime | None
    single_use: bool
    max_uses: int | None
    use_count: int
    verifier_hash: bytes
    key: KeyRegistryRecord
    db_now: datetime


@dataclass(frozen=True, slots=True)
class S2IntentReceipt:
    ledger_id: str
    record_seq: int
    record_hash: bytes
    checkpoint_seq: int
    checkpoint_hash: bytes
    receipt_canonical: bytes
    intent_digest: bytes


@dataclass(frozen=True, slots=True)
class S5FinalizationReceipt:
    ledger_id: str
    record_seq: int
    record_hash: bytes
    checkpoint_seq: int
    checkpoint_hash: bytes
    association_receipt: bytes
    association_digest: bytes
    finalization_evidence_ref: str
    finalization_digest: bytes
    retention_until: datetime | None


class RecoveryReceiptPort(Protocol):
    """Port to the Independent Recovery Authority (implemented in M1.6)."""

    def record_intent(
        self,
        *,
        tenant_id: str,
        gate_id: str,
        event_id: str,
        event_type: str,
        event_digest: bytes,
    ) -> S2IntentReceipt:
        """Record S2 durable intent receipt before S3 commit."""

    def record_commit_association(
        self,
        *,
        tenant_id: str,
        gate_id: str,
        event_id: str,
        outbox_event_id: str,
        s2_receipt: S2IntentReceipt,
    ) -> S5FinalizationReceipt:
        """Record S4 commit association and return S5 finalization evidence."""


@dataclass(frozen=True, slots=True)
class ConsumptionResult:
    new_status: str
    new_use_count: int


def _digest32(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _op_json(
    *,
    binding_id: str,
    application_id: str,
    idempotency_key: str | None = None,
    fingerprint_profile: str | None = None,
    fingerprint_digest_hex: str | None = None,
) -> str:
    obj: dict[str, str] = {"binding_id": binding_id}
    if fingerprint_profile is not None:
        assert idempotency_key is not None and fingerprint_digest_hex is not None
        obj["application_id"] = application_id
        obj["idempotency_key"] = idempotency_key
        obj["fingerprint_profile"] = fingerprint_profile
        obj["fingerprint_digest_hex"] = fingerprint_digest_hex
    return json.dumps(obj, separators=(",", ":"), sort_keys=True)


class AuthRepository:
    """Narrow runtime repository for PostgreSQL-backed bearer authentication."""

    def __init__(self, pool: DatabasePool, database_system_id: str) -> None:
        self._pool = pool
        self._database_system_id = database_system_id

    def get_active_bearer_key(
        self, tenant_id: str, application_id: str
    ) -> KeyRegistryRecord | None:
        """Fetch active bearer-verifier key bound to application scope (outside write locks)."""
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT kr.tenant_id::text, kr.key_id::text, kr.scope_id::text,
                           kr.purpose, kr.state, kr.provider_ref,
                           kr.provider_native_version, kr.registry_epoch
                      FROM udas.key_registry kr
                      JOIN udas.key_scopes ks
                        ON ks.tenant_id = kr.tenant_id AND ks.id = kr.scope_id
                     WHERE kr.tenant_id = %s::uuid
                       AND ks.scope_type = 'application'
                       AND ks.application_id = %s::uuid
                       AND kr.purpose = 'bearer-verifier'
                       AND kr.state = 'active'
                    """,
                    (tenant_id, application_id),
                )
                row = cur.fetchone()
        if row is None:
            return None
        return KeyRegistryRecord(
            tenant_id=row[0],
            key_id=row[1],
            scope_id=row[2],
            purpose=KeyPurpose(row[3]),
            state=KeyState(row[4]),
            provider_ref=row[5],
            native_version=row[6],
            registry_epoch=int(row[7]),
        )

    def get_credential_for_verification(
        self, tenant_id: str, public_id: str
    ) -> VerificationLookup | None:
        """Lookup credential + verifier + bound key + authoritative DB clock."""
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT c.credential_id::text, c.tenant_id::text, c.application_id::text,
                           c.public_id, c.status, c.expires_at, c.rotation_grace_deadline_at,
                           c.single_use, c.max_uses, c.use_count,
                           v.verifier_hash,
                           kr.tenant_id::text, kr.key_id::text, kr.scope_id::text,
                           kr.purpose, kr.state, kr.provider_ref,
                           kr.provider_native_version, kr.registry_epoch,
                           clock_timestamp()
                      FROM udas.credentials c
                      JOIN udas.credential_verifiers v
                        ON v.tenant_id = c.tenant_id AND v.credential_id = c.credential_id
                      JOIN udas.key_registry kr
                        ON kr.tenant_id = v.tenant_id
                       AND kr.key_id = v.key_id
                       AND kr.scope_id = v.key_scope_id
                     WHERE c.tenant_id = %s::uuid
                       AND c.public_id = %s
                    """,
                    (tenant_id, public_id),
                )
                row = cur.fetchone()
        if row is None:
            return None
        key = KeyRegistryRecord(
            tenant_id=row[11],
            key_id=row[12],
            scope_id=row[13],
            purpose=KeyPurpose(row[14]),
            state=KeyState(row[15]),
            provider_ref=row[16],
            native_version=row[17],
            registry_epoch=int(row[18]),
        )
        return VerificationLookup(
            credential_id=row[0],
            tenant_id=row[1],
            application_id=row[2],
            public_id=row[3],
            status=row[4],
            expires_at=row[5],
            rotation_grace_deadline_at=row[6],
            single_use=bool(row[7]),
            max_uses=row[8],
            use_count=int(row[9]),
            verifier_hash=bytes(row[10]),
            key=key,
            db_now=row[19],
        )

    def issue_bearer_credential(
        self,
        *,
        tenant_id: str,
        application_id: str,
        credential_id: str,
        public_id: str,
        policy_version_id: str,
        policy_snapshot_digest: bytes,
        expires_at: datetime,
        single_use: bool,
        max_uses: int | None,
        rotation_grace_seconds: int,
        credential_rotation_grace_seconds: int,
        rotation_interval_seconds: int | None,
        verifier_hash: bytes,
        key: KeyRegistryRecord,
        actor_ref: str,
        idempotency_key: str,
        fingerprint_digest_hex: str,
        recovery_port: RecoveryReceiptPort,
    ) -> None:
        """Persist a new bearer credential through full S1 -> S2 -> S3 -> S5 gates."""
        gate_id = str(uuid4())
        event_id = str(uuid4())
        outbox_id = str(uuid4())
        verifier_id = str(uuid4())
        binding_id = str(uuid4())
        op_ref = f"issue:{gate_id[:12]}"
        canonical_payload = json.dumps(
            {
                "event_type": "credential.issue",
                "tenant_id": tenant_id,
                "application_id": application_id,
                "credential_id": credential_id,
                "public_id": public_id,
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        event_digest = _digest32(canonical_payload)
        targets = json.dumps(
            [
                {
                    "target_type": "credential",
                    "target_id": credential_id,
                    "target_sequence": 1,
                    "application_id": application_id,
                }
            ]
        )
        operation = _op_json(
            binding_id=binding_id,
            application_id=application_id,
            idempotency_key=idempotency_key,
            fingerprint_profile="udas-issue-v1",
            fingerprint_digest_hex=fingerprint_digest_hex,
        )

        # Call external IRA S2 receipt port OUTSIDE any DB row locks.
        s2 = recovery_port.record_intent(
            tenant_id=tenant_id,
            gate_id=gate_id,
            event_id=event_id,
            event_type="credential.issue",
            event_digest=event_digest,
        )
        s5 = recovery_port.record_commit_association(
            tenant_id=tenant_id,
            gate_id=gate_id,
            event_id=event_id,
            outbox_event_id=event_id,
            s2_receipt=s2,
        )

        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT udas.runtime_gate_s1_credential_issue("
                    "%s::uuid,%s::uuid,%s::uuid,%s::bytea,%s,%s,"
                    "'application',%s::uuid,NULL,%s::jsonb,%s::jsonb)",
                    (
                        gate_id,
                        event_id,
                        self._database_system_id,
                        event_digest,
                        op_ref,
                        actor_ref,
                        application_id,
                        targets,
                        operation,
                    ),
                )
                cur.execute(
                    "SELECT udas.runtime_gate_s2_intent_receipt("
                    "%s::uuid,%s::uuid,%s,%s::bytea,%s,%s::bytea,%s::bytea,%s::bytea)",
                    (
                        gate_id,
                        s2.ledger_id,
                        s2.record_seq,
                        s2.record_hash,
                        s2.checkpoint_seq,
                        s2.checkpoint_hash,
                        s2.receipt_canonical,
                        s2.intent_digest,
                    ),
                )
                cur.execute(
                    "SELECT udas.s3_credential_issue("
                    "%s::uuid,%s::uuid,%s::uuid,%s,%s::uuid,%s::bytea,"
                    "%s,%s,%s,%s,%s,%s::uuid,%s::bytea,%s::uuid,%s::uuid,"
                    "%s,%s,%s::uuid,%s::bytea,%s::bytea,%s::bytea,'{}'::jsonb)",
                    (
                        gate_id,
                        application_id,
                        credential_id,
                        public_id,
                        policy_version_id,
                        policy_snapshot_digest,
                        expires_at,
                        single_use,
                        max_uses,
                        rotation_grace_seconds,
                        credential_rotation_grace_seconds,
                        verifier_id,
                        verifier_hash,
                        key.key_id,
                        key.scope_id,
                        key.registry_epoch,
                        rotation_interval_seconds,
                        outbox_id,
                        canonical_payload,
                        event_digest,
                        event_digest,
                    ),
                )
                cur.execute("SELECT pg_current_wal_lsn()")
                lsn_row = cur.fetchone()
                cur.execute(
                    "SELECT udas.runtime_gate_s3_state_committed(%s::uuid,%s::uuid,%s::pg_lsn)",
                    (gate_id, event_id, lsn_row[0] if lsn_row else "0/0"),
                )
                cur.execute(
                    "SELECT udas.runtime_gate_s5_finalize("
                    "%s::uuid,%s::uuid,%s,%s::bytea,%s,%s::bytea,"
                    "%s::bytea,%s::bytea,%s,%s::bytea,%s)",
                    (
                        gate_id,
                        s5.ledger_id,
                        s5.record_seq,
                        s5.record_hash,
                        s5.checkpoint_seq,
                        s5.checkpoint_hash,
                        s5.association_receipt,
                        s5.association_digest,
                        s5.finalization_evidence_ref,
                        s5.finalization_digest,
                        s5.retention_until,
                    ),
                )

    def consume_bearer_credential(
        self,
        *,
        tenant_id: str,
        application_id: str,
        credential_id: str,
        actor_ref: str,
        recovery_port: RecoveryReceiptPort,
    ) -> ConsumptionResult:
        """Atomically consume a verified bearer credential via S1 -> S2 -> S3 -> S5.

        Post-lock expiry and single-use/bounded-use limits are enforced inside
        PostgreSQL `s3_credential_consume()` under `FOR UPDATE`.
        """
        gate_id = str(uuid4())
        event_id = str(uuid4())
        outbox_id = str(uuid4())
        binding_id = str(uuid4())
        op_ref = f"consume:{gate_id[:12]}"
        canonical_payload = json.dumps(
            {
                "event_type": "credential.consume",
                "tenant_id": tenant_id,
                "application_id": application_id,
                "credential_id": credential_id,
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        event_digest = _digest32(canonical_payload)
        targets = json.dumps(
            [
                {
                    "target_type": "credential",
                    "target_id": credential_id,
                    "target_sequence": 1,
                    "application_id": application_id,
                }
            ]
        )
        operation = _op_json(binding_id=binding_id, application_id=application_id)

        s2 = recovery_port.record_intent(
            tenant_id=tenant_id,
            gate_id=gate_id,
            event_id=event_id,
            event_type="credential.consume",
            event_digest=event_digest,
        )
        s5 = recovery_port.record_commit_association(
            tenant_id=tenant_id,
            gate_id=gate_id,
            event_id=event_id,
            outbox_event_id=event_id,
            s2_receipt=s2,
        )

        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT udas.runtime_gate_s1_credential_consume("
                    "%s::uuid,%s::uuid,%s::uuid,%s::bytea,%s,%s,"
                    "%s::uuid,%s::uuid,%s::jsonb,%s::jsonb)",
                    (
                        gate_id,
                        event_id,
                        self._database_system_id,
                        event_digest,
                        op_ref,
                        actor_ref,
                        application_id,
                        credential_id,
                        targets,
                        operation,
                    ),
                )
                cur.execute(
                    "SELECT udas.runtime_gate_s2_intent_receipt("
                    "%s::uuid,%s::uuid,%s,%s::bytea,%s,%s::bytea,%s::bytea,%s::bytea)",
                    (
                        gate_id,
                        s2.ledger_id,
                        s2.record_seq,
                        s2.record_hash,
                        s2.checkpoint_seq,
                        s2.checkpoint_hash,
                        s2.receipt_canonical,
                        s2.intent_digest,
                    ),
                )
                cur.execute(
                    "SELECT new_status, new_use_count FROM udas.s3_credential_consume("
                    "%s::uuid,%s::uuid,%s::uuid,%s::bytea,%s::bytea,%s::bytea,'{}'::jsonb)",
                    (
                        gate_id,
                        credential_id,
                        outbox_id,
                        canonical_payload,
                        event_digest,
                        event_digest,
                    ),
                )
                res_row = cur.fetchone()
                cur.execute("SELECT pg_current_wal_lsn()")
                lsn_row = cur.fetchone()
                cur.execute(
                    "SELECT udas.runtime_gate_s3_state_committed(%s::uuid,%s::uuid,%s::pg_lsn)",
                    (gate_id, event_id, lsn_row[0] if lsn_row else "0/0"),
                )
                cur.execute(
                    "SELECT udas.runtime_gate_s5_finalize("
                    "%s::uuid,%s::uuid,%s,%s::bytea,%s,%s::bytea,"
                    "%s::bytea,%s::bytea,%s,%s::bytea,%s)",
                    (
                        gate_id,
                        s5.ledger_id,
                        s5.record_seq,
                        s5.record_hash,
                        s5.checkpoint_seq,
                        s5.checkpoint_hash,
                        s5.association_receipt,
                        s5.association_digest,
                        s5.finalization_evidence_ref,
                        s5.finalization_digest,
                        s5.retention_until,
                    ),
                )
        assert res_row is not None
        return ConsumptionResult(new_status=res_row[0], new_use_count=int(res_row[1]))
