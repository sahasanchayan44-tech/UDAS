"""Live PostgreSQL 17.12 tests for Phase 4C Workstream A (DEC-13-01 Option A).

IMPORTANT: `_SimulatedWebAuthnVerifier` is an explicit TEST DOUBLE standing in
for external WebAuthn/FIDO2 hardware/browser authenticator interaction because
no pinned WebAuthn library is installed in this environment. It is NOT evidence
of real hardware authenticator or browser ceremony validation.
"""

from __future__ import annotations

import os
import uuid
from typing import Any

import psycopg
from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest

from udas.admin_auth import (
    AdminAuthConfig,
    AdminAuthRepository,
    AdminAuthService,
    ApprovalPolicyError,
    ChallengeError,
    CsrfError,
    EmailRecoveryProhibitedError,
    SessionExpiredError,
    StepUpRequiredError,
    VerifiedAssertion,
    VerifiedRegistration,
    WebAuthnSessionVerifier,
    WebAuthnVerificationError,
    scopes_for_role,
)
from udas.api.app import create_app
from udas.database.errors import ConstraintViolationError, DatabaseUnavailableError
from udas.database.pool import DatabasePool
from udas.runtime.config import RuntimeConfig

CTRL_PG_URL = os.environ.get("UDAS_TEST_CTRL_PG_URL")
RT_PG_URL = os.environ.get("UDAS_TEST_PG_URL")
ADMIN_PG_URL = os.environ.get("UDAS_TEST_ADMIN_PG_URL")

TENANT_A = "11111111-1111-4111-8111-111111111111"
TENANT_B = "22222222-2222-4222-8222-222222222222"


class _SimulatedWebAuthnVerifier:
    """TEST-ONLY simulated WebAuthn verifier double (NOT real FIDO2 crypto)."""

    def verify_registration(
        self,
        *,
        expected_challenge: bytes,
        expected_rp_id: str,
        expected_origins: frozenset[str],
        credential_response: dict[str, Any],
    ) -> VerifiedRegistration:
        assert len(expected_challenge) == 32
        return VerifiedRegistration(
            credential_id=credential_response["cred_id"],
            public_key_cose=b"SIMULATED-COSE-PUBLIC-KEY",
            aaguid=None,
            sign_count=credential_response.get("sign_count", 0),
            user_verified=credential_response.get("uv", True),
        )

    def verify_assertion(
        self,
        *,
        expected_challenge: bytes,
        expected_rp_id: str,
        expected_origins: frozenset[str],
        public_key_cose: bytes,
        current_sign_count: int,
        assertion_response: dict[str, Any],
    ) -> VerifiedAssertion:
        assert len(expected_challenge) == 32
        return VerifiedAssertion(
            credential_id=assertion_response["cred_id"],
            new_sign_count=assertion_response.get("sign_count", current_sign_count + 1),
            user_verified=assertion_response.get("uv", True),
        )


def _auth_cfg() -> AdminAuthConfig:
    return AdminAuthConfig(
        rp_id="admin.example.test",
        allowed_origins=frozenset({"https://admin.example.test"}),
        idle_timeout_seconds=300,
        absolute_timeout_seconds=1800,
        step_up_max_age_seconds=120,
        challenge_ttl_seconds=60,
        recovery_ttl_seconds=600,
    )


def _db_cfg(url: str) -> RuntimeConfig:
    return RuntimeConfig(
        database_url=SecretStr(url),
        db_pool_min_size=1,
        db_pool_max_size=3,
        db_pool_timeout_seconds=3.0,
        db_connect_timeout_seconds=3,
        db_statement_timeout_ms=3000,
        db_lock_timeout_ms=1500,
        environment="test",
    )


def _seed_admin(tenant_id: str, role_ref: str) -> str:
    assert ADMIN_PG_URL is not None
    admin_id = str(uuid.uuid4())
    with psycopg.connect(ADMIN_PG_URL, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO udas.administrators (tenant_id, id, principal_ref, role_ref, status) "
                "VALUES (%s::uuid, %s::uuid, %s, %s, 'active')",
                (tenant_id, admin_id, f"p4c-{admin_id}", role_ref),
            )
    return admin_id


def _cleanup_admins(admin_ids: list[str]) -> None:
    if not ADMIN_PG_URL or not admin_ids:
        return
    with psycopg.connect(ADMIN_PG_URL, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("SET session_replication_role = replica")
            cur.execute(
                "DELETE FROM udas.administrator_recovery_approvals WHERE approver_administrator_id = ANY(%s::uuid[])",
                (admin_ids,),
            )
            cur.execute(
                "DELETE FROM udas.administrator_recovery_requests WHERE target_administrator_id = ANY(%s::uuid[]) "
                "OR created_by_administrator_id = ANY(%s::uuid[])",
                (admin_ids, admin_ids),
            )
            cur.execute(
                "DELETE FROM udas.administrator_sessions WHERE administrator_id = ANY(%s::uuid[])",
                (admin_ids,),
            )
            cur.execute(
                "DELETE FROM udas.administrator_webauthn_credentials WHERE administrator_id = ANY(%s::uuid[])",
                (admin_ids,),
            )
            cur.execute(
                "DELETE FROM udas.administrators WHERE id = ANY(%s::uuid[])",
                (admin_ids,),
            )
            cur.execute("SET session_replication_role = origin")


def test_admin_auth_config_rejects_wildcards_and_bad_durations() -> None:
    with pytest.raises(ValueError):
        AdminAuthConfig(
            rp_id="*.example.test",
            allowed_origins=frozenset({"https://admin.example.test"}),
            idle_timeout_seconds=60,
            absolute_timeout_seconds=120,
            step_up_max_age_seconds=30,
            challenge_ttl_seconds=30,
            recovery_ttl_seconds=60,
        )
    with pytest.raises(ValueError):
        AdminAuthConfig(
            rp_id="admin.example.test",
            allowed_origins=frozenset({"http://insecure.example.test"}),
            idle_timeout_seconds=60,
            absolute_timeout_seconds=120,
            step_up_max_age_seconds=30,
            challenge_ttl_seconds=30,
            recovery_ttl_seconds=60,
        )
    with pytest.raises(ValueError):
        AdminAuthConfig(
            rp_id="admin.example.test",
            allowed_origins=frozenset({"https://admin.example.test"}),
            idle_timeout_seconds=300,
            absolute_timeout_seconds=100,
            step_up_max_age_seconds=30,
            challenge_ttl_seconds=30,
            recovery_ttl_seconds=60,
        )


def test_unknown_role_gets_empty_scopes() -> None:
    assert scopes_for_role("unknown_role") == frozenset()
    assert "audit:read" not in scopes_for_role("operator_readonly")
    assert "audit:read" in scopes_for_role("tenant_admin")


def test_email_only_recovery_prohibited_and_db_down_fails_closed() -> None:
    pool = DatabasePool(_db_cfg("postgresql://u:p@127.0.0.1:1/none"))
    svc = AdminAuthService(_auth_cfg(), AdminAuthRepository(pool), _SimulatedWebAuthnVerifier())
    with pytest.raises(EmailRecoveryProhibitedError):
        svc.start_email_only_recovery("admin@example.test")
    pool.open()
    try:
        with pytest.raises(DatabaseUnavailableError):
            svc.validate_session(TENANT_A, "some-token")
    finally:
        pool.close()


@pytest.mark.skipif(
    not CTRL_PG_URL or not RT_PG_URL or not ADMIN_PG_URL,
    reason="Live PG control/runtime/admin URLs not set",
)
def test_dec13_webauthn_sessions_csrf_stepup_two_person_and_api_integration() -> None:
    assert CTRL_PG_URL is not None and RT_PG_URL is not None and ADMIN_PG_URL is not None
    admin_creator = _seed_admin(TENANT_A, "tenant_admin")
    admin_target = _seed_admin(TENANT_A, "operator_readonly")
    admin_app1 = _seed_admin(TENANT_A, "tenant_admin")
    admin_app2 = _seed_admin(TENANT_A, "security_auditor")
    all_admins = [admin_creator, admin_target, admin_app1, admin_app2]

    ctrl_pool = DatabasePool(_db_cfg(CTRL_PG_URL))
    ctrl_pool.open()
    try:
        repo = AdminAuthRepository(ctrl_pool)
        svc = AdminAuthService(_auth_cfg(), repo, _SimulatedWebAuthnVerifier())

        # 1. Registration: UV=false rejected; valid UV=true succeeds.
        cid_bad, _ = svc.issue_challenge(
            tenant_id=TENANT_A, purpose="register", administrator_id=admin_creator
        )
        with pytest.raises(WebAuthnVerificationError):
            svc.complete_registration(
                tenant_id=TENANT_A,
                administrator_id=admin_creator,
                challenge_id=cid_bad,
                credential_response={"cred_id": os.urandom(16), "uv": False},
            )
        # Replayed challenge rejected.
        with pytest.raises(ChallengeError):
            svc.complete_registration(
                tenant_id=TENANT_A,
                administrator_id=admin_creator,
                challenge_id=cid_bad,
                credential_response={"cred_id": os.urandom(16), "uv": True},
            )

        def _reg_and_auth(admin_id: str) -> tuple[bytes, str, Any]:
            cred_id = os.urandom(16)
            reg_cid, _ = svc.issue_challenge(
                tenant_id=TENANT_A, purpose="register", administrator_id=admin_id
            )
            row_id = svc.complete_registration(
                tenant_id=TENANT_A,
                administrator_id=admin_id,
                challenge_id=reg_cid,
                credential_response={"cred_id": cred_id, "sign_count": 1, "uv": True},
            )
            auth_cid, _ = svc.issue_challenge(tenant_id=TENANT_A, purpose="authenticate")
            issued = svc.complete_authentication(
                tenant_id=TENANT_A,
                challenge_id=auth_cid,
                credential_id=cred_id,
                assertion_response={"cred_id": cred_id, "sign_count": 2, "uv": True},
            )
            return cred_id, row_id, issued

        cred_c, row_c, sess_c = _reg_and_auth(admin_creator)
        _, _, sess_t = _reg_and_auth(admin_target)
        _, _, sess_a1 = _reg_and_auth(admin_app1)
        _, _, sess_a2 = _reg_and_auth(admin_app2)

        # Cookie hardening attributes.
        assert "HttpOnly" in sess_c.cookie_header_value
        assert "Secure" in sess_c.cookie_header_value
        assert "SameSite=Strict" in sess_c.cookie_header_value

        # Wrong-tenant challenge rejected.
        wrong_cid, _ = svc.issue_challenge(tenant_id=TENANT_B, purpose="authenticate")
        with pytest.raises(ChallengeError):
            svc.complete_authentication(
                tenant_id=TENANT_A,
                challenge_id=wrong_cid,
                credential_id=cred_c,
                assertion_response={"cred_id": cred_c, "sign_count": 3, "uv": True},
            )

        # Sign-count regression rejected.
        reg_cid, _ = svc.issue_challenge(tenant_id=TENANT_A, purpose="authenticate")
        with pytest.raises(WebAuthnVerificationError):
            svc.complete_authentication(
                tenant_id=TENANT_A,
                challenge_id=reg_cid,
                credential_id=cred_c,
                assertion_response={"cred_id": cred_c, "sign_count": 1, "uv": True},
            )

        # Plaintext session/CSRF tokens MUST NOT be stored in DB.
        with psycopg.connect(ADMIN_PG_URL, autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT session_token_hash, csrf_token_hash FROM udas.administrator_sessions WHERE id = %s::uuid",
                    (sess_c.session_id,),
                )
                s_hash, c_hash = cur.fetchone()
                assert bytes(s_hash) != sess_c.session_token.encode("utf-8")
                assert bytes(c_hash) != sess_c.csrf_token.encode("utf-8")

        # 2. CSRF & exact Origin enforcement.
        active_c = svc.validate_session(TENANT_A, sess_c.session_token)
        svc.verify_csrf_and_origin(
            active_c, origin="https://admin.example.test", csrf_token=sess_c.csrf_token
        )
        with pytest.raises(CsrfError):
            svc.verify_csrf_and_origin(
                active_c, origin="https://evil.example.test", csrf_token=sess_c.csrf_token
            )
        with pytest.raises(CsrfError):
            svc.verify_csrf_and_origin(
                active_c, origin="https://admin.example.test", csrf_token="wrong-csrf"
            )

        # Tenant isolation: Tenant A session rejected under Tenant B context.
        with pytest.raises(SessionExpiredError):
            svc.validate_session(TENANT_B, sess_c.session_token)

        # 3. FastAPI `/v1/*` integration with WebAuthnSessionVerifier.
        app = create_app(
            _db_cfg(RT_PG_URL),
            control_config=_db_cfg(CTRL_PG_URL),
            admin_verifier=WebAuthnSessionVerifier(svc),
        )
        with TestClient(app) as client:
            # tenant_admin can read /v1/applications and /v1/events.
            r_ok = client.get(
                "/v1/events",
                cookies={"udas_admin_session": sess_c.session_token},
                headers={"X-UDAS-Tenant-ID": TENANT_A},
            )
            assert r_ok.status_code == 200
            # operator_readonly can read /v1/applications but NOT /v1/events (403).
            r_ro_apps = client.get(
                "/v1/applications",
                cookies={"udas_admin_session": sess_t.session_token},
                headers={"X-UDAS-Tenant-ID": TENANT_A},
            )
            assert r_ro_apps.status_code == 200
            r_ro_ev = client.get(
                "/v1/events",
                cookies={"udas_admin_session": sess_t.session_token},
                headers={"X-UDAS-Tenant-ID": TENANT_A},
            )
            assert r_ro_ev.status_code == 403

        # 4. Two-person approval enforcement & approver separation.
        with pytest.raises(ApprovalPolicyError):
            svc.request_recovery(
                tenant_id=TENANT_A,
                session=active_c,
                target_administrator_id=admin_target,
                request_kind="account_recovery",
                reason_code="lost_key",
                required_approvals=1,
            )
        req_id = svc.request_recovery(
            tenant_id=TENANT_A,
            session=active_c,
            target_administrator_id=admin_target,
            request_kind="account_recovery",
            reason_code="lost_key",
            required_approvals=2,
        )
        # Creator self-approval rejected.
        with pytest.raises(ApprovalPolicyError):
            svc.approve_recovery(
                tenant_id=TENANT_A,
                session=active_c,
                request_id=req_id,
                decision="approve",
                approval_evidence_ref="ev-self",
            )
        # Target self-approval rejected.
        active_t = svc.validate_session(TENANT_A, sess_t.session_token)
        with pytest.raises(ApprovalPolicyError):
            svc.approve_recovery(
                tenant_id=TENANT_A,
                session=active_t,
                request_id=req_id,
                decision="approve",
                approval_evidence_ref="ev-target",
            )
        # First independent approver leaves request pending.
        active_a1 = svc.validate_session(TENANT_A, sess_a1.session_token)
        svc.approve_recovery(
            tenant_id=TENANT_A,
            session=active_a1,
            request_id=req_id,
            decision="approve",
            approval_evidence_ref="ev-1",
        )
        assert repo.get_recovery_request_status(TENANT_A, req_id)["status"] == "pending"
        # Same approver trying twice is rejected by unique constraint.
        with pytest.raises(ConstraintViolationError):
            svc.approve_recovery(
                tenant_id=TENANT_A,
                session=active_a1,
                request_id=req_id,
                decision="approve",
                approval_evidence_ref="ev-1-dup",
            )
        # Second distinct approver satisfies quorum -> 'approved'.
        active_a2 = svc.validate_session(TENANT_A, sess_a2.session_token)
        svc.approve_recovery(
            tenant_id=TENANT_A,
            session=active_a2,
            request_id=req_id,
            decision="approve",
            approval_evidence_ref="ev-2",
        )
        assert repo.get_recovery_request_status(TENANT_A, req_id)["status"] == "approved"

        # 5. Stale step-up rejected.
        with psycopg.connect(ADMIN_PG_URL, autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute("SET session_replication_role = replica")
                cur.execute(
                    "UPDATE udas.administrator_sessions "
                    "SET created_at = clock_timestamp() - interval '10 minutes', "
                    "    step_up_at = clock_timestamp() - interval '10 minutes' "
                    "WHERE id = %s::uuid",
                    (sess_c.session_id,),
                )
                cur.execute("SET session_replication_role = origin")
        stale_c = svc.validate_session(TENANT_A, sess_c.session_token)
        with pytest.raises(StepUpRequiredError):
            svc.require_step_up(stale_c)

        # 6. Logout revokes session; revoked authenticator invalidates session.
        assert svc.logout(TENANT_A, sess_c.session_id) is True
        with pytest.raises(SessionExpiredError):
            svc.validate_session(TENANT_A, sess_c.session_token)

        assert repo.revoke_webauthn_credential(TENANT_A, row_c) is True
        with pytest.raises(SessionExpiredError):
            svc.validate_session(TENANT_A, sess_c.session_token)
    finally:
        ctrl_pool.close()
        _cleanup_admins(all_admins)
