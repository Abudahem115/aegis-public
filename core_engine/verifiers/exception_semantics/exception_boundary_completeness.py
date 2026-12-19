"""Completeness status for exception semantics."""

from enum import StrEnum


class ExceptionBoundaryCompleteness(StrEnum):
    """Completeness state for exception semantic boundaries."""

    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
