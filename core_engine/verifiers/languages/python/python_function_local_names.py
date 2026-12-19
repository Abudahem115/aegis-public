"""Derive parser-proven local names for one Python function."""

from ....parsers import ProjectModule, ScopeOwnershipKind, SymbolBindingKind
from .python_function_redirected_names import python_function_redirected_names


def python_function_local_names(
    module: ProjectModule,
    definition_id: str,
) -> frozenset[str]:
    """Exclude directives and dynamic namespace sentinels from local identity."""

    local_kinds = {
        SymbolBindingKind.PARAMETER,
        SymbolBindingKind.WRITE,
    }
    redirected_names = python_function_redirected_names(module, definition_id)
    binding_names = frozenset(
        binding.name
        for binding in module.parsed_module.bindings
        if binding.kind in local_kinds
        and binding.scope.kind is ScopeOwnershipKind.DEFINITION
        and binding.scope.definition_id == definition_id
        and binding.name != "*"
        and binding.name not in redirected_names
    )
    nested_definition_names = frozenset(
        definition.name
        for definition in module.parsed_module.definitions
        if definition.parent_definition_id == definition_id
        and definition.name not in redirected_names
    )
    return binding_names | nested_definition_names
