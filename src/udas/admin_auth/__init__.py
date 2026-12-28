"""UDAS Phase 4C Workstream A — WebAuthn administrator authentication & sessions (DEC-13-01)."""

from .config import AdminAuthConfig
from .errors import (
    AdminAuthError,
    ApprovalPolicyError,
    ChallengeError,
    CsrfError,
    EmailRecoveryProhibitedError,
    SessionExpiredError,
    StepUpRequiredError,
    WebAuthnVerificationError,
)
from .repository import AdminAuthRepository, ROLE_SCOPES, scopes_for_role
from .service import AdminAuthService, IssuedSession, WebAuthnSessionVerifier
from .webauthn_port import VerifiedAssertion, VerifiedRegistration, WebAuthnVerifierPort

__all__ = [
    "AdminAuthConfig",
    "AdminAuthError",
    "AdminAuthRepository",
    "AdminAuthService",
    "ApprovalPolicyError",
    "ChallengeError",
    "CsrfError",
    "EmailRecoveryProhibitedError",
    "IssuedSession",
    "ROLE_SCOPES",
    "SessionExpiredError",
    "StepUpRequiredError",
    "VerifiedAssertion",
    "VerifiedRegistration",
    "WebAuthnSessionVerifier",
    "WebAuthnVerificationError",
    "WebAuthnVerifierPort",
    "scopes_for_role",
]
