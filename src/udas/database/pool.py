"""Bounded psycopg 3 connection pool with explicit lifecycle and health probe."""

from __future__ import annotations

import logging
from contextlib import contextmanager
from typing import Iterator

import psycopg
from psycopg_pool import ConnectionPool, PoolTimeout

from udas.runtime.config import RuntimeConfig

from .errors import DatabaseUnavailableError, PoolExhaustedError

logger = logging.getLogger("udas.database.pool")


class DatabasePool:
    """Managed bounded PostgreSQL connection pool for the runtime identity."""

    def __init__(self, config: RuntimeConfig) -> None:
        self._config = config
        self._pool: ConnectionPool[psycopg.Connection] | None = None

    @property
    def is_open(self) -> bool:
        return self._pool is not None and not self._pool.closed

    def open(self) -> None:
        """Initialize the pool without crashing if DB is temporarily unreachable.

        Readiness probes (`ping()`) distinguish an unavailable database from
        an application startup failure.
        """
        if self._pool is not None:
            return
        self._pool = ConnectionPool(
            conninfo=self._config.database_url.get_secret_value(),
            min_size=self._config.db_pool_min_size,
            max_size=self._config.db_pool_max_size,
            timeout=self._config.db_pool_timeout_seconds,
            kwargs={
                "autocommit": False,
                "connect_timeout": self._config.db_connect_timeout_seconds,
            },
            open=False,
        )
        self._pool.open(wait=False)
        logger.info(
            "database pool initialized",
            extra={
                "fields": {
                    "min_size": self._config.db_pool_min_size,
                    "max_size": self._config.db_pool_max_size,
                    "pool_timeout_seconds": self._config.db_pool_timeout_seconds,
                }
            },
        )

    def close(self) -> None:
        """Close the pool cleanly during application shutdown."""
        if self._pool is not None:
            try:
                self._pool.close(timeout=2.0)
            finally:
                self._pool = None
            logger.info("database pool closed")

    @contextmanager
    def connection(self) -> Iterator[psycopg.Connection]:
        """Borrow a connection with bounded timeout and sanitized errors."""
        if self._pool is None or self._pool.closed:
            raise DatabaseUnavailableError()
        try:
            with self._pool.connection(timeout=self._config.db_pool_timeout_seconds) as conn:
                yield conn
        except PoolTimeout as exc:
            raise PoolExhaustedError() from exc
        except (psycopg.OperationalError, psycopg.InterfaceError) as exc:
            raise DatabaseUnavailableError() from exc

    def ping(self) -> bool:
        """Return True iff PostgreSQL accepts a query within pool/connect bounds."""
        try:
            with self.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
                    row = cur.fetchone()
                conn.rollback()
            return row is not None and row[0] == 1
        except Exception:
            return False

    @property
    def statement_timeout_ms(self) -> int:
        return self._config.db_statement_timeout_ms

    @property
    def lock_timeout_ms(self) -> int:
        return self._config.db_lock_timeout_ms
