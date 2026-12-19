"""Supported language-neutral call argument forms."""

from enum import StrEnum


class CallArgumentKind(StrEnum):
    """How a caller explicitly supplies one value."""

    POSITIONAL = "positional"
    KEYWORD = "keyword"
