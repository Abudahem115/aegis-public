"""Completeness of bounded process-execution classification."""

from enum import StrEnum


class ProcessExecutionCompleteness(StrEnum):
    """Partial means uncertainty was preserved, never treated as safety."""

    COMPLETE = "complete"
    PARTIAL = "partial"
