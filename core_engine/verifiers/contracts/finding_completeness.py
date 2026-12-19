"""Completeness semantics for one local finding."""

from enum import StrEnum


class FindingCompleteness(StrEnum):
    """State that all requirements of the declared model were decided."""

    COMPLETE_FOR_MODELED_SCOPE = "complete_for_modeled_scope"
