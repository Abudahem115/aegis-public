"""Completeness of one bounded interprocedural taint bridge run."""

from enum import StrEnum


class InterproceduralTaintCompleteness(StrEnum):
    """Whether every selected exact binding was safely evaluated."""

    COMPLETE = "complete"
    PARTIAL = "partial"
