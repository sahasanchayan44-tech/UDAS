"""Sanitized exception hierarchy for UDAS administrator auth (DEC-13-01)."""

from __future__ import annotations

from udas.database.errors import DatabaseError


class AdminAuthError(DatabaseError):
    code = "admin_auth_error"
    http_status = 401


class WebAuthnVerificationError(AdminAuthError):
    code = "webauthn_verification_failed"
    http_status = 401

    def __init__(self, message: str = "WebAuthn verification failed.") -> None:
        super().__init__(message)


class ChallengeError(AdminAuthError):
    code = "invalid_challenge"
    http_status = 400

    def __init__(self, message: str = "WebAuthn challenge is invalid, expired, or replayed.") -> None:
        super().__init__(message)


class SessionExpiredError(AdminAuthError):
    code = "session_expired"
    http_status = 401

    def __init__(self, message: str = "Administrator session is expired or revoked.") -> None:
        super().__init__(message)


class CsrfError(AdminAuthError):
    code = "csrf_validation_failed"
    http_status = 403

    def __init__(self, message: str = "CSRF or origin validation failed.") -> None:
        super().__init__(message)


class StepUpRequiredError(AdminAuthError):
    code = "step_up_required"
    http_status = 403

    def __init__(self, message: str = "Fresh WebAuthn step-up authentication is required.") -> None:
        super().__init__(message)


class ApprovalPolicyError(AdminAuthError):
    code = "approval_policy_violation"
    http_status = 403

    def __init__(self, message: str = "Two-person approval policy requirement not satisfied.") -> None:
        super().__init__(message)


class EmailRecoveryProhibitedError(AdminAuthError):
    code = "email_recovery_prohibited"
    http_status = 403

    def __init__(self, message: str = "Email-only administrator recovery is prohibited.") -> None:
        super().__init__(message)
