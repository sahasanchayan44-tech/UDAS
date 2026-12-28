"""Fail-closed transaction-local tenant context helper for PostgreSQL."""

from __future__ import annotations

import re
from contextlib import contextmanager
from typing import Iterator

import psycopg
from psycopg import errors as pg_errors

from .errors import (
    ConstraintViolationError,
    DatabaseError,
    DatabaseUnavailableError,
    PermissionDeniedError,
    TenantContextError,
)
from .pool import DatabasePool

_CANONICAL_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)


def validate_canonical_tenant_id(tenant_id: str | None) -> str:
    """Reject missing, malformed, uppercase, or non-canonical tenant UUIDs."""
    if not isinstance(tenant_id, str) or not _CANONICAL_UUID_RE.fullmatch(tenant_id):
        raise TenantContextError()
    return tenant_id


@contextmanager
def tenant_transaction(pool: DatabasePool, tenant_id: str | None) -> Iterator[psycopg.Connection]:
    """Open an explicit bounded transaction scoped to one canonical tenant UUID.

    Sets transaction-local `app.current_tenant_id`, `statement_timeout`, and
    `lock_timeout` via `set_config(..., is_local=true)` so state never leaks
    across pooled connections. Commits on clean exit and rolls back on error.
    """
    canonical_tenant = validate_canonical_tenant_id(tenant_id)
    with pool.connection() as conn:
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT set_config('app.current_tenant_id', %s, true), "
                    "set_config('statement_timeout', %s, true), "
                    "set_config('lock_timeout', %s, true)",
                    (
                        canonical_tenant,
                        f"{pool.statement_timeout_ms}ms",
                        f"{pool.lock_timeout_ms}ms",
                    ),
                )
            yield conn
            conn.commit()
        except DatabaseError:
            conn.rollback()
            raise
        except pg_errors.InsufficientPrivilege as exc:
            conn.rollback()
            raise PermissionDeniedError() from exc
        except (
            pg_errors.CheckViolation,
            pg_errors.ForeignKeyViolation,
            pg_errors.UniqueViolation,
            pg_errors.NotNullViolation,
            pg_errors.ObjectNotInPrerequisiteState,
        ) as exc:
            conn.rollback()
            raise ConstraintViolationError() from exc
        except (psycopg.OperationalError, psycopg.InterfaceError) as exc:
            if not conn.closed:
                conn.rollback()
            raise DatabaseUnavailableError() from exc
        except Exception:
            if not conn.closed:
                conn.rollback()
            raise
