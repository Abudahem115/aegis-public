"""Completeness status for semantic readiness."""

from enum import StrEnum


class SemanticReadinessCompleteness(StrEnum):
    """Overall completeness state for function or module semantic readiness."""

    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
