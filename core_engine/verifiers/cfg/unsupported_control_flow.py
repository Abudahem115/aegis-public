"""Immutable record of syntax outside the implemented CFG model."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class UnsupportedControlFlow:
    """Preserve unsupported syntax as explicit downstream uncertainty."""

    syntax_kind: str
    span: SourceSpan
    reason: str
