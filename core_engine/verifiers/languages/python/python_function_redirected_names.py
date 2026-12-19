"""Read Python global/nonlocal name redirections for one function."""

from ....parsers import ProjectModule, ScopeOwnershipKind, SymbolBindingKind


def python_function_redirected_names(
    module: ProjectModule,
    definition_id: str,
) -> frozenset[str]:
    """Return names whose writes and reads are outside local-only coverage."""

    return frozenset(
        binding.name
        for binding in module.parsed_module.bindings
        if binding.kind
        in {
            SymbolBindingKind.GLOBAL_DIRECTIVE,
            SymbolBindingKind.NONLOCAL_DIRECTIVE,
        }
        and binding.scope.kind is ScopeOwnershipKind.DEFINITION
        and binding.scope.definition_id == definition_id
    )
