"""Provider-neutral key references and the narrow HMAC provider interface.

Implementations must keep raw key material inside the provider boundary, enforce
purpose and lifecycle state, and bind each logical key ID to one immutable
provider/native-version pair. This repository intentionally supplies no
production or local key provider.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Protocol
from uuid import UUID

from .errors import InvalidKeyError, KeyPurposeMismatchError, KeyStateError


class KeyPurpose(str, Enum):
    BEARER_VERIFIER = "bearer-verifier"
    APPLICATION_AUTH = "application-auth"


class KeyState(str, Enum):
    ACTIVE = "active"
    VERIFY_ONLY = "verify_only"
    RETIRED = "retired"


@dataclass(frozen=True, slots=True)
class KeyVersion:
    """Immutable logical and provider version reference, never key material."""

    key_id: UUID
    purpose: KeyPurpose
    state: KeyState
    provider_ref: str
    native_version: str

    def __post_init__(self) -> None:
        if not isinstance(self.key_id, UUID):
            raise InvalidKeyError()
        if not isinstance(self.purpose, KeyPurpose):
            raise InvalidKeyError()
        if not isinstance(self.state, KeyState):
            raise InvalidKeyError()
        if not isinstance(self.provider_ref, str) or not self.provider_ref:
            raise InvalidKeyError()
        if not isinstance(self.native_version, str) or not self.native_version:
            raise InvalidKeyError()

    def require_purpose(self, purpose: KeyPurpose) -> None:
        if self.purpose is not purpose:
            raise KeyPurposeMismatchError()

    def require_issuance_state(self) -> None:
        if self.state is not KeyState.ACTIVE:
            raise KeyStateError()

    def require_verification_state(self) -> None:
        if self.state not in (KeyState.ACTIVE, KeyState.VERIFY_ONLY):
            raise KeyStateError()


class KeyProvider(Protocol):
    """HMAC operations that never return or accept raw key bytes."""

    def compute_mac_for_issuance(
        self, key_version: KeyVersion, message: bytes
    ) -> bytes:
        """Compute a full HMAC-SHA256 tag for an Active exact key version."""

    def compute_mac_for_verification(
        self, key_version: KeyVersion, message: bytes
    ) -> bytes:
        """Compute a full HMAC-SHA256 tag for an Active/Verify-only version."""

