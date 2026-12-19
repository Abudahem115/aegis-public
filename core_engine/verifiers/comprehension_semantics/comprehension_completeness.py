"""Completeness status for comprehension semantics."""

from enum import StrEnum


class ComprehensionCompleteness(StrEnum):
    """Completeness state for comprehension semantic facts."""

    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
