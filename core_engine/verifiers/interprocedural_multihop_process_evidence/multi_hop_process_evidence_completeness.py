"""Completeness status for one multi-hop process evidence pairing."""

from enum import StrEnum


class MultiHopProcessEvidenceCompleteness(StrEnum):
    """Completeness state of one multi-hop-flow-to-process-invocation pairing."""

    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
