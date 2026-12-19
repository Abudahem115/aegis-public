"""Language identifiers shared by parser contracts and IR."""

from enum import StrEnum


class LanguageId(StrEnum):
    """Stable, language-neutral identifier for a parser implementation."""

    PYTHON = "python"
