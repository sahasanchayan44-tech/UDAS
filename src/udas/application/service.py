"""Application service coordinating runtime foundation operations.

Blocked operations intentionally NOT implemented pending owner approval/infra:
- Application-auth HMAC encoding & full issuance/verification HTTP routes
  (Vault Transit Mode A + IRA S1-S6 services not yet implemented)
- Rate limiting & proxy CIDR trust (DEC-11-01 pending)
- Admin auth, WebAuthn recovery & session lifetimes (DEC-13-01 pending)
- CORS allowlist & internal TLS matrix (DEC-14-01 pending)
- Natural credential expiry audit policy (PGR-003 pending)
"""

from __future__ import annotations

from udas.database.pool import DatabasePool


class RuntimeService:
    """Thin application layer exposing foundation health/readiness semantics."""

    def __init__(self, pool: DatabasePool) -> None:
        self._pool = pool

    def is_live(self) -> bool:
        return True

    def is_ready(self) -> bool:
        return self._pool.ping()
