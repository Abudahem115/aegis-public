"""Completeness state for interprocedural return taint results."""

from enum import Enum, unique


@unique
class InterproceduralReturnTaintCompleteness(Enum):
    """Conservative completeness classification."""

    COMPLETE = "complete"
    PARTIAL = "partial"
