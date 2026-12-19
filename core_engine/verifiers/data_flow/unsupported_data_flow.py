"""Explicit uncertainty outside the implemented data-flow model."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class UnsupportedDataFlow:
    """Preserve one syntax or namespace gap as downstream uncertainty."""

    syntax_kind: str
    span: SourceSpan
    reason: str
