"""Narrow runtime PostgreSQL repository.

Strictly calls approved read views/tables and allowlisted `SECURITY DEFINER`
procedures under the dedicated runtime login identity. Never performs direct
INSERT/UPDATE/DELETE against tenant tables and never calls control-plane procs.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .pool import DatabasePool
from .tenant import tenant_transaction


@dataclass(frozen=True, slots=True)
class TenantSummary:
    tenant_id: str
    slug: str
    status: str


class RuntimeRepository:
    """Thin, explicit-transaction repository over the M1.5 PostgreSQL schema."""

    def __init__(self, pool: DatabasePool) -> None:
        self._pool = pool

    def get_current_tenant(self, tenant_id: str) -> TenantSummary | None:
        """Read the active tenant row strictly under forced RLS and tenant GUC."""
        with tenant_transaction(self._pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id::text, slug, status FROM udas.tenants WHERE id = %s::uuid",
                    (tenant_id,),
                )
                row = cur.fetchone()
        if row is None:
            return None
        return TenantSummary(tenant_id=row[0], slug=row[1], status=row[2])

    def resolve_application_credential(self, app_key_id: str) -> dict[str, Any] | None:
        """Invoke the allowlisted `pre_auth_resolve_application_credential` resolver."""
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT tenant_id::text, application_id::text, key_id::text, key_scope_id::text "
                    "FROM udas.pre_auth_resolve_application_credential(%s)",
                    (app_key_id,),
                )
                row = cur.fetchone()
            conn.rollback()
        if row is None:
            return None
        return {
            "tenant_id": row[0],
            "application_id": row[1],
            "key_id": row[2],
            "key_scope_id": row[3],
        }
