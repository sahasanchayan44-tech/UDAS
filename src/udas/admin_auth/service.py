"""WebAuthn administrator authentication, sessions, CSRF, step-up & recovery (DEC-13-01)."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

from fastapi import Request

from udas.api.admin_auth import AdminPrincipal

from .config import AdminAuthConfig
from .errors import (
    ApprovalPolicyError,
    ChallengeError,
    CsrfError,
    EmailRecoveryProhibitedError,
    SessionExpiredError,
    StepUpRequiredError,
    WebAuthnVerificationError,
)
from .repository import ActiveSessionRecord, AdminAuthRepository, scopes_for_role
from .webauthn_port import WebAuthnVerifierPort


def _sha256_bytes(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8")).digest()


@dataclass(frozen=True, slots=True)
class _ChallengeEntry:
    tenant_id: str
    administrator_id: str | None
    purpose: str
    challenge: bytes
    expires_at_mono: float


@dataclass(frozen=True, slots=True)
class IssuedSession:
    session_id: str
    session_token: str
    csrf_token: str
    cookie_header_value: str


class AdminAuthService:
    """Orchestrates WebAuthn ceremonies, sessions, CSRF, step-up, and recovery."""

    def __init__(
        self,
        config: AdminAuthConfig,
        repository: AdminAuthRepository,
        webauthn_verifier: WebAuthnVerifierPort,
    ) -> None:
        self._cfg = config
        self._repo = repository
        self._verifier = webauthn_verifier
        self._lock = threading.Lock()
        self._challenges: dict[str, _ChallengeEntry] = {}

    def issue_challenge(
        self, *, tenant_id: str, purpose: str, administrator_id: str | None = None
    ) -> tuple[str, bytes]:
        """Issue a single-use, tenant-bound, TTL-bounded WebAuthn challenge.

        NOTE: In-memory challenge store is single-process only; multi-worker
        deployments require an external TTL store (e.g. Redis or DB table).
        """
        if purpose not in ("register", "authenticate", "step_up"):
            raise ChallengeError("Unsupported challenge purpose.")
        challenge_id = secrets.token_urlsafe(24)
        challenge = secrets.token_bytes(32)
        entry = _ChallengeEntry(
            tenant_id=tenant_id,
            administrator_id=administrator_id,
            purpose=purpose,
            challenge=challenge,
            expires_at_mono=time.monotonic() + self._cfg.challenge_ttl_seconds,
        )
        with self._lock:
            self._challenges[challenge_id] = entry
        return challenge_id, challenge

    def _consume_challenge(
        self, challenge_id: str, *, tenant_id: str, purpose: str, administrator_id: str | None = None
    ) -> bytes:
        with self._lock:
            entry = self._challenges.pop(challenge_id, None)
        if entry is None:
            raise ChallengeError()
        if time.monotonic() >= entry.expires_at_mono:
            raise ChallengeError()
        if entry.tenant_id != tenant_id or entry.purpose != purpose:
            raise ChallengeError()
        if administrator_id is not None and entry.administrator_id not in (None, administrator_id):
            raise ChallengeError()
        return entry.challenge

    def format_session_cookie(self, session_token: str) -> str:
        """Build strict HttpOnly; Secure; SameSite=Strict cookie value."""
        return (
            f"{self._cfg.session_cookie_name}={session_token}; "
            f"Path=/; HttpOnly; Secure; SameSite=Strict; "
            f"Max-Age={self._cfg.absolute_timeout_seconds}"
        )

    def complete_registration(
        self,
        *,
        tenant_id: str,
        administrator_id: str,
        challenge_id: str,
        credential_response: dict[str, Any],
    ) -> str:
        admin = self._repo.get_admin_by_id(tenant_id, administrator_id)
        if admin is None or admin.status != "active":
            raise WebAuthnVerificationError("Administrator is not active.")
        challenge = self._consume_challenge(
            challenge_id, tenant_id=tenant_id, purpose="register", administrator_id=administrator_id
        )
        verified = self._verifier.verify_registration(
            expected_challenge=challenge,
            expected_rp_id=self._cfg.rp_id,
            expected_origins=self._cfg.allowed_origins,
            credential_response=credential_response,
        )
        if not verified.user_verified:
            raise WebAuthnVerificationError("User verification is mandatory.")
        return self._repo.register_webauthn_credential(
            tenant_id,
            administrator_id,
            credential_id=verified.credential_id,
            public_key_cose=verified.public_key_cose,
            aaguid=verified.aaguid,
            sign_count=verified.sign_count,
            transports=verified.transports,
            backup_eligible=verified.backup_eligible,
            backup_state=verified.backup_state,
        )

    def complete_authentication(
        self,
        *,
        tenant_id: str,
        challenge_id: str,
        credential_id: bytes,
        assertion_response: dict[str, Any],
    ) -> IssuedSession:
        challenge = self._consume_challenge(challenge_id, tenant_id=tenant_id, purpose="authenticate")
        cred = self._repo.get_webauthn_credential(tenant_id, credential_id)
        if cred is None or cred.status != "active":
            raise WebAuthnVerificationError("Authenticator is unknown or revoked.")
        admin = self._repo.get_admin_by_id(tenant_id, cred.administrator_id)
        if admin is None or admin.status != "active":
            raise WebAuthnVerificationError("Administrator is not active.")
        verified = self._verifier.verify_assertion(
            expected_challenge=challenge,
            expected_rp_id=self._cfg.rp_id,
            expected_origins=self._cfg.allowed_origins,
            public_key_cose=cred.public_key_cose,
            current_sign_count=cred.sign_count,
            assertion_response=assertion_response,
        )
        if not verified.user_verified:
            raise WebAuthnVerificationError("User verification is mandatory.")
        if verified.new_sign_count < cred.sign_count or (
            cred.sign_count > 0 and verified.new_sign_count == cred.sign_count
        ):
            raise WebAuthnVerificationError("Authenticator signature counter regression.")
        self._repo.update_sign_count(tenant_id, cred.id, verified.new_sign_count)

        session_token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        session_id = self._repo.create_session(
            tenant_id,
            cred.administrator_id,
            cred.id,
            session_token_hash=_sha256_bytes(session_token),
            csrf_token_hash=_sha256_bytes(csrf_token),
            idle_timeout_seconds=self._cfg.idle_timeout_seconds,
            absolute_timeout_seconds=self._cfg.absolute_timeout_seconds,
            with_step_up=True,
        )
        return IssuedSession(
            session_id=session_id,
            session_token=session_token,
            csrf_token=csrf_token,
            cookie_header_value=self.format_session_cookie(session_token),
        )

    def validate_session(self, tenant_id: str, session_token: str) -> ActiveSessionRecord:
        if not session_token:
            raise SessionExpiredError()
        rec = self._repo.validate_and_touch_session(
            tenant_id,
            _sha256_bytes(session_token),
            idle_timeout_seconds=self._cfg.idle_timeout_seconds,
            step_up_max_age_seconds=self._cfg.step_up_max_age_seconds,
        )
        if rec is None:
            raise SessionExpiredError()
        return rec

    def verify_csrf_and_origin(
        self, session: ActiveSessionRecord, *, origin: str | None, csrf_token: str | None
    ) -> None:
        if origin is None or origin not in self._cfg.allowed_origins:
            raise CsrfError("Origin is not in the exact allowlist.")
        if not csrf_token:
            raise CsrfError("Missing CSRF token.")
        presented_hash = _sha256_bytes(csrf_token)
        if not hmac.compare_digest(presented_hash, session.csrf_token_hash):
            raise CsrfError("Invalid CSRF token.")

    def require_step_up(self, session: ActiveSessionRecord) -> None:
        if not session.step_up_fresh:
            raise StepUpRequiredError()

    def complete_step_up(
        self,
        *,
        tenant_id: str,
        session: ActiveSessionRecord,
        challenge_id: str,
        credential_id: bytes,
        assertion_response: dict[str, Any],
    ) -> None:
        challenge = self._consume_challenge(
            challenge_id, tenant_id=tenant_id, purpose="step_up", administrator_id=session.administrator_id
        )
        cred = self._repo.get_webauthn_credential(tenant_id, credential_id)
        if cred is None or cred.status != "active" or cred.administrator_id != session.administrator_id:
            raise WebAuthnVerificationError("Authenticator mismatch.")
        verified = self._verifier.verify_assertion(
            expected_challenge=challenge,
            expected_rp_id=self._cfg.rp_id,
            expected_origins=self._cfg.allowed_origins,
            public_key_cose=cred.public_key_cose,
            current_sign_count=cred.sign_count,
            assertion_response=assertion_response,
        )
        if not verified.user_verified:
            raise WebAuthnVerificationError("User verification is mandatory.")
        if verified.new_sign_count < cred.sign_count or (
            cred.sign_count > 0 and verified.new_sign_count == cred.sign_count
        ):
            raise WebAuthnVerificationError("Authenticator signature counter regression.")
        self._repo.update_sign_count(tenant_id, cred.id, verified.new_sign_count)
        if not self._repo.record_step_up(tenant_id, session.session_id):
            raise SessionExpiredError()

    def logout(self, tenant_id: str, session_id: str) -> bool:
        return self._repo.revoke_session(tenant_id, session_id)

    def start_email_only_recovery(self, *_args: Any, **_kwargs: Any) -> None:
        """DEC-13-01: email-only administrator recovery is unconditionally prohibited."""
        raise EmailRecoveryProhibitedError()

    def request_recovery(
        self,
        *,
        tenant_id: str,
        session: ActiveSessionRecord,
        target_administrator_id: str,
        request_kind: str,
        reason_code: str,
        required_approvals: int = 2,
    ) -> str:
        self.require_step_up(session)
        return self._repo.create_recovery_request(
            tenant_id,
            target_administrator_id=target_administrator_id,
            created_by_administrator_id=session.administrator_id,
            request_kind=request_kind,
            reason_code=reason_code,
            expires_in_seconds=self._cfg.recovery_ttl_seconds,
            required_approvals=required_approvals,
        )

    def approve_recovery(
        self,
        *,
        tenant_id: str,
        session: ActiveSessionRecord,
        request_id: str,
        decision: str,
        approval_evidence_ref: str,
    ) -> str:
        self.require_step_up(session)
        if not approval_evidence_ref:
            raise ApprovalPolicyError("Approval evidence reference is required.")
        return self._repo.record_recovery_approval(
            tenant_id,
            request_id=request_id,
            approver_administrator_id=session.administrator_id,
            decision=decision,
            approval_evidence_ref=approval_evidence_ref,
        )


class WebAuthnSessionVerifier:
    """Adapter implementing `udas.api.admin_auth.AdminAuthVerifier` over real PG sessions."""

    def __init__(self, service: AdminAuthService, cookie_name: str = "udas_admin_session") -> None:
        self._service = service
        self._cookie_name = cookie_name

    def verify_request(self, request: Request) -> AdminPrincipal | None:
        token = request.cookies.get(self._cookie_name)
        tenant_id = request.headers.get("X-UDAS-Tenant-ID")
        if not token or not tenant_id:
            return None
        try:
            session = self._service.validate_session(tenant_id, token)
        except Exception:
            return None
        return AdminPrincipal(
            tenant_id=session.tenant_id,
            principal_id=session.administrator_id,
            role=session.role_ref,
            scopes=scopes_for_role(session.role_ref),
        )
