"""Immutable top-level symbol summary."""

from dataclasses import dataclass

from ..foundation import SourceSpan
from .symbol_kind import SymbolKind


@dataclass(frozen=True, slots=True)
class TopLevelSymbol:
    """One module-level declaration in deterministic source order."""

    name: str
    kind: SymbolKind
    span: SourceSpan
