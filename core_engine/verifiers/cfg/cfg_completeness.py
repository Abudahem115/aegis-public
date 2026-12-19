"""Explicit completeness state for one bounded CFG."""

from enum import StrEnum


class CFGCompleteness(StrEnum):
    """Whether all control-flow constructs in scope were modeled."""

    COMPLETE = "complete"
    PARTIAL = "partial"
