"""Completeness of the bounded interprocedural value boundary."""

from enum import StrEnum


class InterproceduralCompleteness(StrEnum):
    """Whether every selected resolved boundary was mapped exactly."""

    COMPLETE = "complete"
    PARTIAL = "partial"
