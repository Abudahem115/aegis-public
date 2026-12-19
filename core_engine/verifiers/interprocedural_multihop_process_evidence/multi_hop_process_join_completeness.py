"""Completeness status for one project-wide multi-hop process join result."""

from enum import StrEnum


class MultiHopProcessJoinCompleteness(StrEnum):
    """Completeness state of a whole MultiHopProcessJoinResult."""

    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
