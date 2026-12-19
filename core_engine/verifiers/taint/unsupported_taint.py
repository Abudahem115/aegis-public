"""Explicit uncertainty outside the first taint slice."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class UnsupportedTaint:
    """One construct that prevents a complete result in declared scope."""

    syntax_kind: str
    span: SourceSpan
    reason: str
