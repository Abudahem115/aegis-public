"""Completeness status for multi-hop interprocedural analysis."""

from enum import StrEnum


class MultiHopCompleteness(StrEnum):
    """Completeness state of multi-hop flow propagation."""

    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
