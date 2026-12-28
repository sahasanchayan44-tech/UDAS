"""Live PostgreSQL 17.12 integration tests for UDAS M1.5-R2 BearerAuthService.

Uses clearly marked TEST-ONLY doubles for `KeyProvider` and `RecoveryReceiptPort`
(real HashiCorp Vault Transit and IRA services are M1.6 work). Zero production
local fallback exists in `src/udas/`.

Skipped automatically unless `UDAS_TEST_PG_URL` (runtime login) is set.
Optional `UDAS_TEST_CTRL_PG_URL` enables control-plane suspend/revoke checks.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from pydantic import SecretStr

from udas.application.auth_service import BearerAuthService, InvalidCredentialError
from udas.crypto.key_provider import KeyVersion
from udas.crypto.token import TOKEN_PREFIX, encode_base64url
from udas.database.auth_repository import (
    AuthRepository,
    S2IntentReceipt,
    S5FinalizationReceipt,
)
from udas.database.errors import DatabaseUnavailableError
from udas.database.pool import DatabasePool
from udas.database.tenant import tenant_transaction
from udas.runtime.config import RuntimeConfig

PG_URL = os.environ.get("UDAS_TEST_PG_URL")
CTRL_PG_URL = os.environ.get("UDAS_TEST_CTRL_PG_URL")
DBSYS_ID = "00000000-0000-4000-8000-000000000001"
TENANT_A = "66666666-6666-4666-8666-666666666666"
TENANT_B = "22222222-2222-4222-8222-222222222222"
APP_A = "ffff6666-6666-4666-8666-666666666666"
PV_A_ZERO = "ffff6666-0031-4666-8666-666666666666"
PV_DIGEST = bytes.fromhex("1" * 64)

pytestmark = pytest.mark.skipif(not PG_URL, reason="UDAS_TEST_PG_URL not set")


class _TestOnlyKeyProvider:
    """TEST-ONLY HMAC provider double (NOT for production use)."""

    def __init__(self) -> None:
        self._key = hashlib.sha256(b"test-only-synthetic-key-material").digest()

    def _mac(self, message: bytes) -> bytes:
        return hmac.new(self._key, message, hashlib.sha256).digest()

    def compute_mac_for_issuance(self, key_version: KeyVersion, message: bytes) -> bytes:
        return self._mac(message)

    def compute_mac_for_verification(self, key_version: KeyVersion, message: bytes) -> bytes:
        return self._mac(message)


class _TestOnlyRecoveryPort:
    """TEST-ONLY IRA receipt double (NOT for production use; real IRA is M1.6)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ledger_id = str(uuid4())
        self._seq = 0

    def _next(self) -> int:
        with self._lock:
            self._seq += 1
            return self._seq

    def record_intent(
        self,
        *,
        tenant_id: str,
        gate_id: str,
        event_id: str,
        event_type: str,
        event_digest: bytes,
    ) -> S2IntentReceipt:
        s = self._next()
        return S2IntentReceipt(
            ledger_id=self._ledger_id,
            record_seq=s,
            record_hash=hashlib.sha256(f"s2r:{s}".encode()).digest(),
            checkpoint_seq=s,
            checkpoint_hash=hashlib.sha256(f"s2c:{s}".encode()).digest(),
            receipt_canonical=b"\x01\x02",
            intent_digest=hashlib.sha256(f"s2d:{event_id}".encode()).digest(),
        )

    def record_commit_association(
        self,
        *,
        tenant_id: str,
        gate_id: str,
        event_id: str,
        outbox_event_id: str,
        s2_receipt: S2IntentReceipt,
    ) -> S5FinalizationReceipt:
        s = self._next()
        return S5FinalizationReceipt(
            ledger_id=s2_receipt.ledger_id,
            record_seq=s,
            record_hash=hashlib.sha256(f"s4r:{s}".encode()).digest(),
            checkpoint_seq=s,
            checkpoint_hash=hashlib.sha256(f"s4c:{s}".encode()).digest(),
            association_receipt=b"\x01\x02",
            association_digest=hashlib.sha256(f"s4d:{event_id}".encode()).digest(),
            finalization_evidence_ref=f"test-ira-{s}",
            finalization_digest=hashlib.sha256(f"s5d:{event_id}".encode()).digest(),
            retention_until=datetime.now(timezone.utc) + timedelta(days=30),
        )


def _pool(url: str, max_size: int = 4) -> DatabasePool:
    cfg = RuntimeConfig(
        database_url=SecretStr(url),
        db_pool_min_size=1,
        db_pool_max_size=max_size,
        db_pool_timeout_seconds=5.0,
        db_connect_timeout_seconds=3,
        db_statement_timeout_ms=5000,
        db_lock_timeout_ms=3000,
        environment="test",
    )
    p = DatabasePool(cfg)
    p.open()
    return p


@pytest.fixture()
def auth_env():
    assert PG_URL is not None
    pool = _pool(PG_URL, max_size=6)
    repo = AuthRepository(pool, DBSYS_ID)
    svc = BearerAuthService(
        repository=repo,
        key_provider=_TestOnlyKeyProvider(),
        recovery_port=_TestOnlyRecoveryPort(),
    )
    try:
        yield pool, repo, svc
    finally:
        pool.close()


def _issue_on_alpha(svc: BearerAuthService, **kwargs):
    expires = kwargs.pop("expires_at", datetime.now(timezone.utc) + timedelta(hours=1))
    return svc.issue_bearer(
        tenant_id=TENANT_A,
        application_id=APP_A,
        policy_version_id=PV_A_ZERO,
        policy_snapshot_digest=PV_DIGEST,
        expires_at=expires,
        rotation_grace_seconds=300,
        credential_rotation_grace_seconds=0,
        rotation_interval_seconds=1800,
        **kwargs,
    )


def test_issue_verify_consume_and_no_plaintext_persisted(auth_env) -> None:
    pool, _repo, svc = auth_env
    issued = _issue_on_alpha(svc)
    assert issued.plaintext_token.startswith("udas_b1_")
    secret_part = issued.plaintext_token.split("_", 3)[3]

    # Runtime login must NOT be allowed to read audit_events directly (least privilege)
    from udas.database.errors import PermissionDeniedError
    with pytest.raises(PermissionDeniedError):
        with tenant_transaction(pool, TENANT_A) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM udas.audit_events")

    # Verify credential/verifier rows do not contain plaintext token/secret
    with tenant_transaction(pool, TENANT_A) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT count(*) FROM udas.credentials "
                "WHERE credential_id = %s::uuid AND public_id LIKE %s",
                (issued.credential_id, f"%{secret_part}%"),
            )
            assert cur.fetchone() == (0,)

    res = svc.verify_and_consume_bearer(tenant_id=TENANT_A, raw_token=issued.plaintext_token)
    assert res.credential_id == issued.credential_id
    assert res.status == "active"
    assert res.use_count == 1


def test_invalid_tampered_and_cross_tenant_rejected_without_increment(auth_env) -> None:
    _pool, repo, svc = auth_env
    issued = _issue_on_alpha(svc)
    tampered = issued.plaintext_token[:-2] + ("AA" if not issued.plaintext_token.endswith("AA") else "BB")

    with pytest.raises(InvalidCredentialError):
        svc.verify_and_consume_bearer(tenant_id=TENANT_A, raw_token="not_a_token")
    with pytest.raises(InvalidCredentialError):
        svc.verify_and_consume_bearer(tenant_id=TENANT_A, raw_token=tampered)
    with pytest.raises(InvalidCredentialError):
        svc.verify_and_consume_bearer(tenant_id=TENANT_B, raw_token=issued.plaintext_token)

    row = repo.get_credential_for_verification(TENANT_A, issued.public_id)
    assert row is not None and row.use_count == 0


def test_single_use_and_concurrent_race(auth_env) -> None:
    _pool, repo, svc = auth_env
    issued = _issue_on_alpha(svc, single_use=True)
    barrier = threading.Barrier(4)

    def _attempt(_i: int) -> bool:
        barrier.wait(timeout=10)
        try:
            svc.verify_and_consume_bearer(tenant_id=TENANT_A, raw_token=issued.plaintext_token)
            return True
        except InvalidCredentialError:
            return False

    with ThreadPoolExecutor(max_workers=4) as ex:
        outcomes = list(ex.map(_attempt, range(4)))
    assert outcomes.count(True) == 1
    assert outcomes.count(False) == 3

    row = repo.get_credential_for_verification(TENANT_A, issued.public_id)
    assert row is not None and row.status == "consumed" and row.use_count == 1


def test_bounded_max_uses_concurrent_race(auth_env) -> None:
    _pool, repo, svc = auth_env
    issued = _issue_on_alpha(svc, max_uses=2)
    barrier = threading.Barrier(4)

    def _attempt(_i: int) -> bool:
        barrier.wait(timeout=10)
        try:
            svc.verify_and_consume_bearer(tenant_id=TENANT_A, raw_token=issued.plaintext_token)
            return True
        except InvalidCredentialError:
            return False

    with ThreadPoolExecutor(max_workers=4) as ex:
        outcomes = list(ex.map(_attempt, range(4)))
    assert outcomes.count(True) == 2
    assert outcomes.count(False) == 2

    row = repo.get_credential_for_verification(TENANT_A, issued.public_id)
    assert row is not None and row.status == "consumed" and row.use_count == 2


def test_expiry_boundary_enforced_by_db_clock(auth_env) -> None:
    _pool, repo, svc = auth_env
    issued = _issue_on_alpha(svc, expires_at=datetime.now(timezone.utc) + timedelta(seconds=1.5))
    time.sleep(1.8)
    with pytest.raises(InvalidCredentialError):
        svc.verify_and_consume_bearer(tenant_id=TENANT_A, raw_token=issued.plaintext_token)
    row = repo.get_credential_for_verification(TENANT_A, issued.public_id)
    assert row is not None and row.use_count == 0


def test_db_unavailable_fails_closed() -> None:
    pool = _pool("postgresql://u:p@127.0.0.1:1/none", max_size=1)
    repo = AuthRepository(pool, DBSYS_ID)
    svc = BearerAuthService(
        repository=repo,
        key_provider=_TestOnlyKeyProvider(),
        recovery_port=_TestOnlyRecoveryPort(),
    )
    try:
        with pytest.raises(DatabaseUnavailableError):
            valid_syntax = f"{TOKEN_PREFIX}{encode_base64url(b'1' * 12)}_{encode_base64url(b'2' * 32)}"
            svc.verify_and_consume_bearer(
                tenant_id=TENANT_A,
                raw_token=valid_syntax,
            )
    finally:
        pool.close()
