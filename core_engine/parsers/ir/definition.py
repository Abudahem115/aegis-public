"""Language-neutral immutable named definition."""

from dataclasses import dataclass

from ..foundation import SourceSpan
from .symbol_kind import SymbolKind


@dataclass(frozen=True, slots=True)
class Definition:
    """One named function or class and its structural parent."""

    definition_id: str
    name: str
    qualified_name: str
    kind: SymbolKind
    parent_definition_id: str | None
    span: SourceSpan
    name_span: SourceSpan
