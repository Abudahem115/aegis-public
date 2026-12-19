"""Completeness status for literal location semantics."""

from enum import StrEnum


class LiteralLocationCompleteness(StrEnum):
    """Completeness state for literal location facts."""

    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
