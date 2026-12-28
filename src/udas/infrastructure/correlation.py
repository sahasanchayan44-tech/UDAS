"""Request correlation identifier management using contextvars."""

from __future__ import annotations

import re
from contextvars import ContextVar
from uuid import uuid4

_CORRELATION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_correlation_id_var: ContextVar[str | None] = ContextVar("udas_correlation_id", default=None)


def normalize_or_generate_correlation_id(raw: str | None) -> str:
    """Accept safe client correlation IDs or generate a fresh UUIDv4."""
    if raw is not None and _CORRELATION_ID_RE.fullmatch(raw):
        return raw
    return str(uuid4())


def set_correlation_id(value: str) -> None:
    _correlation_id_var.set(value)


def get_correlation_id() -> str | None:
    return _correlation_id_var.get()
