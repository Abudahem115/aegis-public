"""Immutable lookup index for one validated Python ParsedModule."""

from collections.abc import Mapping
from dataclasses import dataclass

from ....ir import (
    AnonymousScope,
    Definition,
    ImportReference,
    ParsedModule,
    ScopeOwnership,
    SymbolBinding,
)


@dataclass(frozen=True, slots=True)
class PythonModuleIndex:
    """Bound repeated lexical lookups without changing normalized IR."""

    parsed_module: ParsedModule
    definitions_by_id: Mapping[str, Definition]
    anonymous_scopes_by_id: Mapping[str, AnonymousScope]
    imports_by_scope_name: Mapping[
        tuple[ScopeOwnership, str],
        tuple[ImportReference, ...],
    ]
    definitions_by_scope_name: Mapping[
        tuple[ScopeOwnership, str],
        tuple[Definition, ...],
    ]
    bindings_by_scope_name: Mapping[
        tuple[ScopeOwnership, str],
        tuple[SymbolBinding, ...],
    ]
