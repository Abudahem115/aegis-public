"""Completeness status for dynamic semantics."""

from enum import StrEnum


class DynamicBoundaryCompleteness(StrEnum):
    """Completeness state for dynamic semantic boundaries."""

    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
