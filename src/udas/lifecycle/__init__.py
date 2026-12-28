"""Credential lifecycle domain and repository boundaries."""

from .models import (
    CredentialExpiredError,
    CredentialNotFoundError,
    CredentialProtocol,
    CredentialRecord,
    CredentialStatus,
    CredentialView,
    DuplicateCredentialError,
    InvalidCredentialError,
    InvalidTransitionError,
    LifecycleError,
    LifecycleEvent,
    LifecycleEventType,
    LifecycleRepositoryError,
    LifecycleResult,
    VerifierMetadata,
)
from .repository import CredentialRepository, InMemoryCredentialRepository
from .service import CredentialLifecycleService

__all__ = [
    "CredentialExpiredError",
    "CredentialLifecycleService",
    "CredentialNotFoundError",
    "CredentialProtocol",
    "CredentialRecord",
    "CredentialRepository",
    "CredentialStatus",
    "CredentialView",
    "DuplicateCredentialError",
    "InMemoryCredentialRepository",
    "InvalidCredentialError",
    "InvalidTransitionError",
    "LifecycleError",
    "LifecycleEvent",
    "LifecycleEventType",
    "LifecycleRepositoryError",
    "LifecycleResult",
    "VerifierMetadata",
]
