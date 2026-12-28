"""Sanitized database exception hierarchy for UDAS M1.5-R1."""

from __future__ import annotations


class DatabaseError(Exception):
    """Base sanitized database error (never carries raw SQL or DSN)."""

    code: str = "database_error"
    http_status: int = 500

    def __init__(self, message: str = "Database operation failed.") -> None:
        super().__init__(message)
        self.message = message


class TenantContextError(DatabaseError):
    code = "invalid_tenant_context"
    http_status = 400

    def __init__(self, message: str = "Valid canonical tenant context is required.") -> None:
        super().__init__(message)


class DatabaseUnavailableError(DatabaseError):
    code = "database_unavailable"
    http_status = 503

    def __init__(self, message: str = "Database is currently unavailable.") -> None:
        super().__init__(message)


class PoolExhaustedError(DatabaseUnavailableError):
    code = "database_pool_exhausted"
    http_status = 503

    def __init__(self, message: str = "Database connection pool is exhausted.") -> None:
        super().__init__(message)


class PermissionDeniedError(DatabaseError):
    code = "permission_denied"
    http_status = 403

    def __init__(self, message: str = "Operation is not permitted.") -> None:
        super().__init__(message)


class ConstraintViolationError(DatabaseError):
    code = "constraint_violation"
    http_status = 409

    def __init__(self, message: str = "Operation violated a database constraint.") -> None:
        super().__init__(message)


class ControlPoolUnavailableError(DatabaseError):
    code = "control_pool_unavailable"
    http_status = 503

    def __init__(self, message: str = "Control-plane audit database pool is unavailable.") -> None:
        super().__init__(message)


class InvalidCursorError(DatabaseError):
    code = "invalid_cursor"
    http_status = 400

    def __init__(self, message: str = "Pagination cursor is invalid for this resource or tenant.") -> None:
        super().__init__(message)
