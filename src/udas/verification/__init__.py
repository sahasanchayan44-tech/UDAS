"""M1.4 bearer authentication verification pipeline."""

from .models import (
    AuthenticationReason,
    AuthenticationResult,
    CredentialMetadata,
    PublicFailureCategory,
    VerificationRequest,
)
from .service import VerificationDependencies, authenticate_bearer

__all__ = [
    "AuthenticationReason",
    "AuthenticationResult",
    "CredentialMetadata",
    "PublicFailureCategory",
    "VerificationDependencies",
    "VerificationRequest",
    "authenticate_bearer",
]
