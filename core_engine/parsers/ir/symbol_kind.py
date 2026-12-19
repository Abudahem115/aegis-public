"""Language-neutral top-level symbol kinds."""

from enum import StrEnum


class SymbolKind(StrEnum):
    """Small common set proven by the first Python vertical slice."""

    FUNCTION = "function"
    CLASS = "class"
