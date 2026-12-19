"""Completeness of an interprocedural process join or element."""

from enum import StrEnum


class InterproceduralProcessJoinCompleteness(StrEnum):
    """Explicit closed-world completeness state."""

    COMPLETE = "complete"
    PARTIAL = "partial"
