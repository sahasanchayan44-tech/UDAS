"""Sanitized structured errors for policy configuration and evaluation."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class PolicyIssue:
    """A stable policy failure identifier, without caller-supplied values."""

    field: str
    code: str
    scope: str


class PolicyValidationError(ValueError):
    """Raised when policy or credential inputs fail deterministic validation."""

    def __init__(self, issues: tuple[PolicyIssue, ...]) -> None:
        self.issues = issues
        codes = ", ".join(issue.code for issue in issues)
        super().__init__(f"policy validation failed: {codes}")
