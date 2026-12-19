"""Conservative lexical identity proof for one Python built-in name."""

from ....parsers import (
    ProjectModule,
    ScopeOwnershipKind,
    SourceSpan,
    SymbolBindingKind,
)


def python_builtin_name_is_trusted(
    module: ProjectModule,
    definition_id: str | None,
    name: str,
    ignored_dynamic_namespace_spans: frozenset[SourceSpan] = frozenset(),
) -> bool:
    """Reject visible imports, definitions, bindings, and namespace hazards."""

    definitions_by_id = {
        definition.definition_id: definition
        for definition in module.parsed_module.definitions
    }
    visible_definition_ids: set[str] = set()
    current_id = definition_id
    if current_id == "<module>":
        current_id = None
    while current_id is not None:
        if current_id in visible_definition_ids:
            return False
        definition = definitions_by_id.get(current_id)
        if definition is None:
            return False
        visible_definition_ids.add(current_id)
        current_id = definition.parent_definition_id

    if any(
        (
            reference.scope.kind is ScopeOwnershipKind.MODULE
            or (
                reference.scope.kind is ScopeOwnershipKind.DEFINITION
                and reference.scope.definition_id in visible_definition_ids
            )
        )
        and (reference.local_name == name or reference.imported_name == "*")
        for reference in module.parsed_module.imports
    ):
        return False
    if any(
        definition.name == name
        and (
            definition.parent_definition_id is None
            or definition.parent_definition_id in visible_definition_ids
        )
        for definition in module.parsed_module.definitions
    ):
        return False
    return not any(
        (
            binding.scope.kind is ScopeOwnershipKind.MODULE
            or (
                binding.scope.kind is ScopeOwnershipKind.DEFINITION
                and binding.scope.definition_id in visible_definition_ids
            )
        )
        and (
            binding.name == name
            or (
                binding.kind is SymbolBindingKind.DYNAMIC_NAMESPACE
                and binding.span not in ignored_dynamic_namespace_spans
            )
        )
        for binding in module.parsed_module.bindings
    )
