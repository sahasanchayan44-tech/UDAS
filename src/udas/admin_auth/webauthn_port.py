"""Provider-agnostic WebAuthn verification port (DEC-13-01 Option A).

No unreviewed local cryptographic fallback is embedded here. A real
deployment MUST bind a pinned, audited WebAuthn/FIDO2 verification library
implementing `WebAuthnVerifierPort`. Tests supply an explicit simulated double.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True, slots=True)
class VerifiedRegistration:
    credential_id: bytes
    public_key_cose: bytes
    aaguid: str | None
    sign_count: int
    user_verified: bool
    transports: str | None = None
    backup_eligible: bool = False
    backup_state: bool = False


@dataclass(frozen=True, slots=True)
class VerifiedAssertion:
    credential_id: bytes
    new_sign_count: int
    user_verified: bool


class WebAuthnVerifierPort(Protocol):
    """Contract for verifying WebAuthn registration & authentication ceremonies."""

    def verify_registration(
        self,
        *,
        expected_challenge: bytes,
        expected_rp_id: str,
        expected_origins: frozenset[str],
        credential_response: dict[str, Any],
    ) -> VerifiedRegistration:
        """Verify WebAuthn registration response with mandatory user verification."""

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
        """Verify WebAuthn assertion response with mandatory user verification."""
