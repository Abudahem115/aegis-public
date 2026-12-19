"""Completeness state for bounded data-flow output."""

from enum import StrEnum


class DataFlowCompleteness(StrEnum):
    """Whether all syntax in the declared data-flow scope was modeled."""

    COMPLETE = "complete"
    PARTIAL = "partial"
