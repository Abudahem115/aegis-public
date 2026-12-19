"""Completeness enum for return bindings."""

from enum import Enum


class ReturnBindingCompleteness(Enum):
    """Indicates whether a return binding or project mapping is complete."""

    COMPLETE = "complete"
    PARTIAL = "partial"
