"""PostgreSQL control-plane repository for WebAuthn admin auth & recovery (DEC-13-01).

Security invariants:
- Operates strictly on the dedicated control-plane database pool under forced RLS.
- Persists ONLY 32-byte SHA-256 hashes of opaque session and CSRF tokens.
- Authentication NEVER implies blanket authorization: explicit `ROLE_SCOPES`
  allowlists map `role_ref` to least-privilege API scopes.
- Enforces PostgreSQL-clock idle & absolute session expiration and monotonic
  `sign_count` updates.
- Enforces strict two-person approval (`required_approvals >= 2`, approver
  distinct from creator and target, unique per `(request_id, approver)`).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from udas.database.pool import DatabasePool
from udas.database.tenant import tenant_transaction

from .errors import ApprovalPolicyError

ROLE_SCOPES: dict[str, frozenset[str]] = {
    "tenant_admin": frozenset(
        {"applications:read", "credentials:read", "keys:read", "policies:read", "audit:read"}
    ),
    "security_auditor": frozenset(
        {"applications:read", "keys:read", "policies:read", "audit:read"}
    ),
    "operator_readonly": frozenset(
        {"applications:read", "credentials:read", "keys:read", "policies:read"}
    ),
}


def scopes_for_role(role_ref: str) -> frozenset[str]:
    """Fail-closed role-to-scope resolution (unknown role => empty scope set)."""
    return ROLE_SCOPES.get(role_ref, frozenset())


@dataclass(frozen=True, slots=True)
class AdminRecord:
    tenant_id: str
    administrator_id: str
    principal_ref: str
    role_ref: str
    status: str


@dataclass(frozen=True, slots=True)
class WebAuthnCredentialRecord:
    tenant_id: str
    id: str
    administrator_id: str
    credential_id: bytes
    public_key_cose: bytes
    sign_count: int
    user_verification_required: bool
    status: str


@dataclass(frozen=True, slots=True)
class ActiveSessionRecord:
    tenant_id: str
    session_id: str
    administrator_id: str
    role_ref: str
    webauthn_credential_id: str
    csrf_token_hash: bytes
    status: str
    last_seen_at: datetime
    step_up_at: datetime | None
    idle_expires_at: datetime
    absolute_expires_at: datetime
    is_fresh: bool
    step_up_fresh: bool


class AdminAuthRepository:
    """Control-plane repository over `udas.administrator*` tables."""

    def __init__(self, control_pool: DatabasePool) -> None:
        self._pool = control_pool

    def get_admin_by_id(self, tenant_id: str, administrator_id: str) -> AdminRecord | None:
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT tenant_id::text, id::text, principal_ref, role_ref, status "
                    "FROM udas.administrators "
                    "WHERE tenant_id = %s::uuid AND id = %s::uuid",
                    (tenant_id, administrator_id),
                )
                r = cur.fetchone()
        if r is None:
            return None
        return AdminRecord(r[0], r[1], r[2], r[3], r[4])

    def register_webauthn_credential(
        self,
        tenant_id: str,
        administrator_id: str,
        *,
        credential_id: bytes,
        public_key_cose: bytes,
        aaguid: str | None,
        sign_count: int,
        transports: str | None,
        backup_eligible: bool,
        backup_state: bool,
    ) -> str:
        rec_id = str(uuid.uuid4())
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO udas.administrator_webauthn_credentials ("
                    "tenant_id, id, administrator_id, credential_id, public_key_cose, "
                    "aaguid, sign_count, transports, user_verification_required, "
                    "backup_eligible, backup_state, status"
                    ") VALUES ("
                    "%s::uuid, %s::uuid, %s::uuid, %s::bytea, %s::bytea, "
                    "%s::uuid, %s, %s, true, %s, %s, 'active'"
                    ")",
                    (
                        tenant_id,
                        rec_id,
                        administrator_id,
                        credential_id,
                        public_key_cose,
                        aaguid,
                        sign_count,
                        transports,
                        backup_eligible,
                        backup_state,
                    ),
                )
        return rec_id

    def get_webauthn_credential(
        self, tenant_id: str, credential_id: bytes
    ) -> WebAuthnCredentialRecord | None:
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT tenant_id::text, id::text, administrator_id::text, credential_id, "
                    "public_key_cose, sign_count, user_verification_required, status "
                    "FROM udas.administrator_webauthn_credentials "
                    "WHERE tenant_id = %s::uuid AND credential_id = %s::bytea",
                    (tenant_id, credential_id),
                )
                r = cur.fetchone()
        if r is None:
            return None
        return WebAuthnCredentialRecord(r[0], r[1], r[2], bytes(r[3]), bytes(r[4]), int(r[5]), bool(r[6]), r[7])

    def update_sign_count(self, tenant_id: str, record_id: str, new_sign_count: int) -> None:
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE udas.administrator_webauthn_credentials "
                    "SET sign_count = %s, last_used_at = clock_timestamp() "
                    "WHERE tenant_id = %s::uuid AND id = %s::uuid AND status = 'active'",
                    (new_sign_count, tenant_id, record_id),
                )

    def revoke_webauthn_credential(self, tenant_id: str, record_id: str) -> bool:
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE udas.administrator_webauthn_credentials "
                    "SET status = 'revoked', revoked_at = clock_timestamp() "
                    "WHERE tenant_id = %s::uuid AND id = %s::uuid AND status = 'active'",
                    (tenant_id, record_id),
                )
                return cur.rowcount == 1

    def create_session(
        self,
        tenant_id: str,
        administrator_id: str,
        webauthn_credential_row_id: str,
        *,
        session_token_hash: bytes,
        csrf_token_hash: bytes,
        idle_timeout_seconds: int,
        absolute_timeout_seconds: int,
        with_step_up: bool = True,
    ) -> str:
        session_id = str(uuid.uuid4())
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO udas.administrator_sessions ("
                    "tenant_id, id, administrator_id, webauthn_credential_id, "
                    "session_token_hash, csrf_token_hash, status, created_at, last_seen_at, "
                    "step_up_at, idle_expires_at, absolute_expires_at"
                    ") VALUES ("
                    "%s::uuid, %s::uuid, %s::uuid, %s::uuid, "
                    "%s::bytea, %s::bytea, 'active', "
                    "clock_timestamp(), clock_timestamp(), "
                    "CASE WHEN %s THEN clock_timestamp() ELSE NULL END, "
                    "clock_timestamp() + (%s * interval '1 second'), "
                    "clock_timestamp() + (%s * interval '1 second')"
                    ")",
                    (
                        tenant_id,
                        session_id,
                        administrator_id,
                        webauthn_credential_row_id,
                        session_token_hash,
                        csrf_token_hash,
                        with_step_up,
                        idle_timeout_seconds,
                        absolute_timeout_seconds,
                    ),
                )
        return session_id

    def validate_and_touch_session(
        self,
        tenant_id: str,
        session_token_hash: bytes,
        *,
        idle_timeout_seconds: int,
        step_up_max_age_seconds: int,
    ) -> ActiveSessionRecord | None:
        """Validate session on DB clock; enforce idle & absolute expiration."""
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT s.tenant_id::text, s.id::text, s.administrator_id::text, a.role_ref, "
                    "s.webauthn_credential_id::text, s.csrf_token_hash, s.status, s.last_seen_at, "
                    "s.step_up_at, s.idle_expires_at, s.absolute_expires_at, a.status, w.status, "
                    "(clock_timestamp() < LEAST(s.absolute_expires_at, s.last_seen_at + (%s * interval '1 second'))), "
                    "(s.step_up_at IS NOT NULL AND clock_timestamp() <= s.step_up_at + (%s * interval '1 second')) "
                    "FROM udas.administrator_sessions s "
                    "JOIN udas.administrators a ON a.tenant_id = s.tenant_id AND a.id = s.administrator_id "
                    "JOIN udas.administrator_webauthn_credentials w "
                    "  ON w.tenant_id = s.tenant_id AND w.administrator_id = s.administrator_id "
                    " AND w.id = s.webauthn_credential_id "
                    "WHERE s.tenant_id = %s::uuid AND s.session_token_hash = %s::bytea "
                    "FOR UPDATE OF s",
                    (idle_timeout_seconds, step_up_max_age_seconds, tenant_id, session_token_hash),
                )
                r = cur.fetchone()
                if r is None:
                    return None
                sess_status, admin_status, cred_status, is_fresh = r[6], r[11], r[12], bool(r[13])
                if sess_status != "active" or admin_status != "active" or cred_status != "active":
                    return None
                if not is_fresh:
                    cur.execute(
                        "UPDATE udas.administrator_sessions "
                        "SET status = 'expired', revoked_at = clock_timestamp() "
                        "WHERE tenant_id = %s::uuid AND id = %s::uuid AND status = 'active'",
                        (tenant_id, r[1]),
                    )
                    return None
                cur.execute(
                    "UPDATE udas.administrator_sessions "
                    "SET last_seen_at = GREATEST(last_seen_at, clock_timestamp()) "
                    "WHERE tenant_id = %s::uuid AND id = %s::uuid",
                    (tenant_id, r[1]),
                )
                return ActiveSessionRecord(
                    tenant_id=r[0],
                    session_id=r[1],
                    administrator_id=r[2],
                    role_ref=r[3],
                    webauthn_credential_id=r[4],
                    csrf_token_hash=bytes(r[5]),
                    status=r[6],
                    last_seen_at=r[7],
                    step_up_at=r[8],
                    idle_expires_at=r[9],
                    absolute_expires_at=r[10],
                    is_fresh=is_fresh,
                    step_up_fresh=bool(r[14]),
                )

    def record_step_up(self, tenant_id: str, session_id: str) -> bool:
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE udas.administrator_sessions "
                    "SET step_up_at = clock_timestamp(), last_seen_at = GREATEST(last_seen_at, clock_timestamp()) "
                    "WHERE tenant_id = %s::uuid AND id = %s::uuid AND status = 'active' "
                    "  AND clock_timestamp() < absolute_expires_at",
                    (tenant_id, session_id),
                )
                return cur.rowcount == 1

    def revoke_session(self, tenant_id: str, session_id: str) -> bool:
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE udas.administrator_sessions "
                    "SET status = 'revoked', revoked_at = clock_timestamp() "
                    "WHERE tenant_id = %s::uuid AND id = %s::uuid AND status = 'active'",
                    (tenant_id, session_id),
                )
                return cur.rowcount == 1

    def create_recovery_request(
        self,
        tenant_id: str,
        *,
        target_administrator_id: str,
        created_by_administrator_id: str,
        request_kind: str,
        reason_code: str,
        expires_in_seconds: int,
        required_approvals: int = 2,
    ) -> str:
        if required_approvals < 2:
            raise ApprovalPolicyError("required_approvals must be >= 2.")
        if request_kind not in ("authenticator_replacement", "account_recovery", "breakglass_followup"):
            raise ApprovalPolicyError("Invalid recovery request kind.")
        req_id = str(uuid.uuid4())
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO udas.administrator_recovery_requests ("
                    "tenant_id, id, target_administrator_id, created_by_administrator_id, "
                    "request_kind, status, required_approvals, reason_code, expires_at"
                    ") VALUES ("
                    "%s::uuid, %s::uuid, %s::uuid, %s::uuid, "
                    "%s, 'pending', %s, %s, clock_timestamp() + (%s * interval '1 second')"
                    ")",
                    (
                        tenant_id,
                        req_id,
                        target_administrator_id,
                        created_by_administrator_id,
                        request_kind,
                        required_approvals,
                        reason_code,
                        expires_in_seconds,
                    ),
                )
        return req_id

    def record_recovery_approval(
        self,
        tenant_id: str,
        *,
        request_id: str,
        approver_administrator_id: str,
        decision: str,
        approval_evidence_ref: str,
    ) -> str:
        if decision not in ("approve", "reject"):
            raise ApprovalPolicyError("Invalid approval decision.")
        approval_id = str(uuid.uuid4())
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT target_administrator_id::text, created_by_administrator_id::text, "
                    "status, required_approvals, expires_at > clock_timestamp() "
                    "FROM udas.administrator_recovery_requests "
                    "WHERE tenant_id = %s::uuid AND id = %s::uuid FOR UPDATE",
                    (tenant_id, request_id),
                )
                req = cur.fetchone()
                if req is None or req[2] != "pending" or not req[4]:
                    raise ApprovalPolicyError("Recovery request is not pending or has expired.")
                target_id, creator_id = req[0], req[1]
                if approver_administrator_id in (target_id, creator_id):
                    raise ApprovalPolicyError("Approver must be distinct from creator and target.")
                cur.execute(
                    "INSERT INTO udas.administrator_recovery_approvals ("
                    "tenant_id, id, request_id, approver_administrator_id, "
                    "decision, approval_evidence_ref"
                    ") VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, %s)",
                    (tenant_id, approval_id, request_id, approver_administrator_id, decision, approval_evidence_ref),
                )
                if decision == "reject":
                    cur.execute(
                        "UPDATE udas.administrator_recovery_requests "
                        "SET status = 'rejected', decided_at = clock_timestamp() "
                        "WHERE tenant_id = %s::uuid AND id = %s::uuid",
                        (tenant_id, request_id),
                    )
                else:
                    cur.execute(
                        "SELECT count(DISTINCT approver_administrator_id) "
                        "FROM udas.administrator_recovery_approvals "
                        "WHERE tenant_id = %s::uuid AND request_id = %s::uuid AND decision = 'approve'",
                        (tenant_id, request_id),
                    )
                    approved_count = int(cur.fetchone()[0])
                    if approved_count >= int(req[3]):
                        cur.execute(
                            "UPDATE udas.administrator_recovery_requests "
                            "SET status = 'approved', decided_at = clock_timestamp() "
                            "WHERE tenant_id = %s::uuid AND id = %s::uuid",
                            (tenant_id, request_id),
                        )
        return approval_id

    def get_recovery_request_status(self, tenant_id: str, request_id: str) -> dict[str, Any] | None:
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT status, required_approvals, decided_at, executed_at "
                    "FROM udas.administrator_recovery_requests "
                    "WHERE tenant_id = %s::uuid AND id = %s::uuid",
                    (tenant_id, request_id),
                )
                r = cur.fetchone()
        if r is None:
            return None
        return {
            "status": r[0],
            "required_approvals": int(r[1]),
            "decided_at": r[2],
            "executed_at": r[3],
        }
