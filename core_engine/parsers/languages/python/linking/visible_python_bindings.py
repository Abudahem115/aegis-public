"""Select the nearest effective Python bindings for one call target root."""

from ....ir import (
    CallReference,
    ScopeOwnership,
    ScopeOwnershipKind,
    SymbolBindingKind,
)
from .python_module_index import PythonModuleIndex
from .python_scope_chain import python_scope_chain
from .python_visible_bindings import PythonVisibleBindings


def visible_python_bindings(
    binding_name: str,
    call: CallReference,
    module_index: PythonModuleIndex,
) -> PythonVisibleBindings:
    """Apply lexical, global, and nonlocal rules without runtime guessing."""

    chain = python_scope_chain(call.scope, module_index)
    pending_nonlocal = ()
    global_only = False
    module_scope = ScopeOwnership(
        kind=ScopeOwnershipKind.MODULE,
        definition_id=None,
        scope_id=None,
    )
    for owner in chain:
        if global_only and owner != module_scope:
            continue
        imports = module_index.imports_by_scope_name.get(
            (owner, binding_name), ()
        ) + module_index.imports_by_scope_name.get((owner, "*"), ())
        definitions = module_index.definitions_by_scope_name.get(
            (owner, binding_name),
            (),
        )
        symbols = module_index.bindings_by_scope_name.get(
            (owner, binding_name), ()
        ) + module_index.bindings_by_scope_name.get((owner, "*"), ())
        global_directives = tuple(
            symbol
            for symbol in symbols
            if symbol.name == binding_name
            and symbol.kind is SymbolBindingKind.GLOBAL_DIRECTIVE
        )
        nonlocal_directives = tuple(
            symbol
            for symbol in symbols
            if symbol.name == binding_name
            and symbol.kind is SymbolBindingKind.NONLOCAL_DIRECTIVE
        )
        ordinary_symbols = tuple(
            symbol
            for symbol in symbols
            if symbol.kind
            not in {
                SymbolBindingKind.GLOBAL_DIRECTIVE,
                SymbolBindingKind.NONLOCAL_DIRECTIVE,
            }
        )
        if global_directives:
            if pending_nonlocal:
                return PythonVisibleBindings((), (), pending_nonlocal)
            if imports or definitions or ordinary_symbols:
                return PythonVisibleBindings(imports, definitions, ordinary_symbols)
            if owner == module_scope:
                continue
            global_only = True
            continue
        if nonlocal_directives:
            pending_nonlocal = nonlocal_directives
            if imports or definitions or ordinary_symbols:
                return PythonVisibleBindings(imports, definitions, ordinary_symbols)
            continue
        if pending_nonlocal and owner == module_scope:
            return PythonVisibleBindings((), (), pending_nonlocal)
        if imports or definitions or ordinary_symbols:
            return PythonVisibleBindings(imports, definitions, ordinary_symbols)
    return PythonVisibleBindings((), (), pending_nonlocal)
