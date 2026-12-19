"""Completeness state for one bounded taint result."""

from enum import StrEnum


class TaintCompleteness(StrEnum):
    """Whether every construct in the declared taint scope was modeled."""

    COMPLETE = "complete"
    PARTIAL = "partial"
