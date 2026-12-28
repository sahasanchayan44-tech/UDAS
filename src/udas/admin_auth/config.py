"""Deployment-explicit configuration for WebAuthn admin auth (DEC-13-01 / DEC-14-01).

Zero silent production defaults: RP ID, exact allowed origins, and all session /
step-up / challenge / recovery durations MUST be supplied explicitly by the
caller or deployment environment.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AdminAuthConfig:
    rp_id: str
    allowed_origins: frozenset[str]
    idle_timeout_seconds: int
    absolute_timeout_seconds: int
    step_up_max_age_seconds: int
    challenge_ttl_seconds: int
    recovery_ttl_seconds: int
    session_cookie_name: str = "udas_admin_session"
    csrf_header_name: str = "X-CSRF-Token"

    def __post_init__(self) -> None:
        if not self.rp_id or "*" in self.rp_id:
            raise ValueError("rp_id must be an explicit non-wildcard domain")
        if not self.allowed_origins or any(
            not o.startswith("https://") or "*" in o for o in self.allowed_origins
        ):
            raise ValueError("allowed_origins must contain explicit exact https:// origins only")
        if self.idle_timeout_seconds < 1:
            raise ValueError("idle_timeout_seconds must be >= 1")
        if self.absolute_timeout_seconds < self.idle_timeout_seconds:
            raise ValueError("absolute_timeout_seconds must be >= idle_timeout_seconds")
        if self.step_up_max_age_seconds < 1 or self.step_up_max_age_seconds > self.absolute_timeout_seconds:
            raise ValueError("step_up_max_age_seconds must be within 1..absolute_timeout_seconds")
        if self.challenge_ttl_seconds < 1:
            raise ValueError("challenge_ttl_seconds must be >= 1")
        if self.recovery_ttl_seconds < 1:
            raise ValueError("recovery_ttl_seconds must be >= 1")
