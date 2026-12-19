"""One immutable name-binding fact."""

from dataclasses import dataclass

from ..foundation import SourceSpan
from .scope_ownership import ScopeOwnership
from .symbol_binding_kind import SymbolBindingKind


@dataclass(frozen=True, slots=True)
class SymbolBinding:
    """One explicit lexical binding or namespace hazard."""

    name: str
    kind: SymbolBindingKind
    scope: ScopeOwnership
    span: SourceSpan
