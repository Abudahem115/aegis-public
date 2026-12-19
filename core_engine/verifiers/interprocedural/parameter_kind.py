"""Supported language-neutral callable parameter forms."""

from enum import StrEnum


class ParameterKind(StrEnum):
    """How one exact callee parameter accepts caller values."""

    POSITIONAL_ONLY = "positional_only"
    POSITIONAL_OR_KEYWORD = "positional_or_keyword"
    KEYWORD_ONLY = "keyword_only"
