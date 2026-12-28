"""PostgreSQL-backed bearer issuance and verification service (M1.5-R2).

Reuses the protected M1.1 cryptographic core (`udas.crypto.token`,
`udas.crypto.randomness`, `udas.crypto.bearer`) WITHOUT modifying it.

External `KeyProvider` (Vault Transit Mode A in M1.6) and `RecoveryReceiptPort`
(IRA S1-S6 in M1.6) are ALWAYS invoked outside PostgreSQL row locks.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from uuid import uuid4

from udas.crypto.bearer import issue_bearer_verifier, verify_bearer_verifier
from udas.crypto.errors import InvalidBearerTokenError, KeyStateError
from udas.crypto.key_provider import KeyProvider, KeyState
from udas.crypto.randomness import secure_random_bytes
from udas.crypto.token import PUBLIC_ID_BYTES, TOKEN_PREFIX, encode_base64url, parse_bearer_token
from udas.database.auth_repository import AuthRepository, RecoveryReceiptPort
from udas.database.errors import ConstraintViolationError, DatabaseError


class InvalidCredentialError(DatabaseError):
    """Uniform, sanitized authentication failure error."""

    code = "invalid_credential"
    http_status = 401

    def __init__(self) -> None:
        super().__init__("Invalid credential.")


@dataclass(frozen=True, slots=True)
class IssuedTokenResult:
    """Returned ONCE after S5 commit. Never persist or log `plaintext_token`."""

    credential_id: str
    public_id: str
    plaintext_token: str


@dataclass(frozen=True, slots=True)
class VerificationResult:
    credential_id: str
    tenant_id: str
    application_id: str
    status: str
    use_count: int


class BearerAuthService:
    """Coordinates M1.1 crypto, external KeyProvider/IRA ports, and PostgreSQL."""

    def __init__(
        self,
        *,
        repository: AuthRepository,
        key_provider: KeyProvider,
        recovery_port: RecoveryReceiptPort,
    ) -> None:
        self._repo = repository
        self._key_provider = key_provider
        self._recovery_port = recovery_port

    def issue_bearer(
        self,
        *,
        tenant_id: str,
        application_id: str,
        policy_version_id: str,
        policy_snapshot_digest: bytes,
        expires_at: datetime,
        single_use: bool = False,
        max_uses: int | None = None,
        rotation_grace_seconds: int = 0,
        credential_rotation_grace_seconds: int = 0,
        rotation_interval_seconds: int | None = None,
        secret_bytes: int = 32,
        actor_ref: str = "runtime",
        idempotency_key: str | None = None,
    ) -> IssuedTokenResult:
        """Issue a new bearer credential and return its one-time plaintext token."""
        if not 16 <= secret_bytes <= 32:
            raise ValueError("secret_bytes must be between 16 and 32")

        key = self._repo.get_active_bearer_key(tenant_id, application_id)
        if key is None:
            raise ConstraintViolationError("No active bearer-verifier key available.")

        public_id_raw = secure_random_bytes(PUBLIC_ID_BYTES)
        secret_raw = secure_random_bytes(secret_bytes)
        public_id = encode_base64url(public_id_raw)
        secret_b64 = encode_base64url(secret_raw)
        plaintext_token = f"{TOKEN_PREFIX}{public_id}_{secret_b64}"
        credential_id = str(uuid4())

        # Compute HMAC OUTSIDE PostgreSQL transaction/row locks.
        verifier_hash = issue_bearer_verifier(
            self._key_provider,
            key.to_key_version(),
            tenant_id,
            application_id,
            public_id_raw,
            secret_raw,
        )

        idem = idempotency_key or str(uuid4())
        fp_hex = hashlib.sha256(
            f"{tenant_id}:{application_id}:{policy_version_id}:{idem}".encode("utf-8")
        ).hexdigest()

        self._repo.issue_bearer_credential(
            tenant_id=tenant_id,
            application_id=application_id,
            credential_id=credential_id,
            public_id=public_id,
            policy_version_id=policy_version_id,
            policy_snapshot_digest=policy_snapshot_digest,
            expires_at=expires_at,
            single_use=single_use,
            max_uses=max_uses,
            rotation_grace_seconds=rotation_grace_seconds,
            credential_rotation_grace_seconds=credential_rotation_grace_seconds,
            rotation_interval_seconds=rotation_interval_seconds,
            verifier_hash=verifier_hash,
            key=key,
            actor_ref=actor_ref,
            idempotency_key=idem,
            fingerprint_digest_hex=fp_hex,
            recovery_port=self._recovery_port,
        )
        # Disclose one-time plaintext token ONLY after S5 commit succeeds.
        return IssuedTokenResult(
            credential_id=credential_id,
            public_id=public_id,
            plaintext_token=plaintext_token,
        )

    def verify_and_consume_bearer(
        self,
        *,
        tenant_id: str,
        raw_token: str,
        actor_ref: str = "runtime",
    ) -> VerificationResult:
        """Verify bearer token and atomically record consumption on success only."""
        try:
            parsed = parse_bearer_token(raw_token)
        except InvalidBearerTokenError as exc:
            raise InvalidCredentialError() from exc

        lookup = self._repo.get_credential_for_verification(
            tenant_id, encode_base64url(parsed.public_id)
        )
        if lookup is None:
            raise InvalidCredentialError()

        if lookup.status != "active":
            raise InvalidCredentialError()
        if lookup.key.state not in (KeyState.ACTIVE, KeyState.VERIFY_ONLY):
            raise InvalidCredentialError()
        # Authoritative database clock expiry check (deny when now >= expires_at).
        if lookup.expires_at is not None and lookup.db_now >= lookup.expires_at:
            raise InvalidCredentialError()
        if (
            lookup.rotation_grace_deadline_at is not None
            and lookup.db_now >= lookup.rotation_grace_deadline_at
        ):
            raise InvalidCredentialError()

        # Constant-time HMAC verification OUTSIDE PostgreSQL row locks.
        try:
            mac_ok = verify_bearer_verifier(
                self._key_provider,
                lookup.key.to_key_version(),
                lookup.tenant_id,
                lookup.application_id,
                parsed.public_id,
                parsed.secret,
                lookup.verifier_hash,
            )
        except KeyStateError as exc:
            raise InvalidCredentialError() from exc

        if not mac_ok:
            raise InvalidCredentialError()

        try:
            consumed = self._repo.consume_bearer_credential(
                tenant_id=lookup.tenant_id,
                application_id=lookup.application_id,
                credential_id=lookup.credential_id,
                actor_ref=actor_ref,
                recovery_port=self._recovery_port,
            )
        except ConstraintViolationError as exc:
            raise InvalidCredentialError() from exc

        return VerificationResult(
            credential_id=lookup.credential_id,
            tenant_id=lookup.tenant_id,
            application_id=lookup.application_id,
            status=consumed.new_status,
            use_count=consumed.new_use_count,
        )
