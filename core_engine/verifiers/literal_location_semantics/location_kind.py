"""Literal location construct kinds."""

from enum import StrEnum


class LocationKind(StrEnum):
    """Categories of literal value locations."""

    ATTRIBUTE = "ATTRIBUTE"
    SUBSCRIPT = "SUBSCRIPT"
