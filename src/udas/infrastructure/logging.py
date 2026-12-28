"""Structured JSON logging with deterministic secret redaction."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

from .correlation import get_correlation_id

_REDACTED = "[REDACTED]"
_SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "bearer_token",
        "access_token",
        "refresh_token",
        "client_secret",
        "authorization",
        "dsn",
        "database_url",
        "pgpassword",
        "api_key",
        "raw_key",
        "verifier",
        "verifier_hash",
        "private_key",
        "signing_key",
    }
)
_BEARER_TOKEN_RE = re.compile(r"udas_b1_[A-Za-z0-9_-]{16}_[A-Za-z0-9_-]+")
_DSN_PASS_RE = re.compile(r"(postgres(?:ql)?://[^/\s:@]+:)([^/\s@]+)(@)", re.IGNORECASE)


def redact_string(value: str) -> str:
    """Scrub bearer tokens and DSN passwords from free-form text."""
    value = _BEARER_TOKEN_RE.sub(_REDACTED, value)
    value = _DSN_PASS_RE.sub(r"\1" + _REDACTED + r"\3", value)
    return value


def redact_value(value: Any, *, key: str | None = None) -> Any:
    """Recursively redact sensitive keys and token/DSN patterns."""
    if key is not None and key.lower() in _SENSITIVE_KEYS:
        return _REDACTED
    if isinstance(value, dict):
        return {k: redact_value(v, key=str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(item) for item in value]
    if isinstance(value, str):
        return redact_string(value)
    return value


class JsonRedactingFormatter(logging.Formatter):
    """Emit structured single-line JSON logs with secret redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_string(record.getMessage()),
        }
        cid = get_correlation_id()
        if cid is not None:
            payload["correlation_id"] = cid
        extra_fields = getattr(record, "fields", None)
        if isinstance(extra_fields, dict):
            payload["fields"] = redact_value(extra_fields)
        if record.exc_info:
            payload["exception_type"] = record.exc_info[0].__name__ if record.exc_info[0] else None
        return json.dumps(payload, separators=(",", ":"), sort_keys=True)


def configure_logging(level: str = "INFO") -> logging.Logger:
    """Configure the root `udas` logger with the redacting JSON formatter."""
    logger = logging.getLogger("udas")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    if not any(isinstance(h.formatter, JsonRedactingFormatter) for h in logger.handlers):
        handler = logging.StreamHandler()
        handler.setFormatter(JsonRedactingFormatter())
        logger.addHandler(handler)
    logger.propagate = False
    return logger
