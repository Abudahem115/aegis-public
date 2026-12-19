"""Internal nearest-scope Python binding collection."""

from dataclasses import dataclass

from ....ir import Definition, ImportReference, SymbolBinding


@dataclass(frozen=True, slots=True)
class PythonVisibleBindings:
    """All same-name facts tied at the nearest visible lexical scope."""

    imports: tuple[ImportReference, ...]
    definitions: tuple[Definition, ...]
    symbols: tuple[SymbolBinding, ...]
