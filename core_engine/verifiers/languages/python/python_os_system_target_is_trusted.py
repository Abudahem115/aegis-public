"""Conservative lexical identity proof for the reviewed os.system sink."""

from ....parsers import ProjectModule, ScopeOwnershipKind, SymbolBindingKind


def python_os_system_target_is_trusted(
    module: ProjectModule,
    function_definition_id: str,
) -> bool:
    """Require canonical os import and reject every visible rebinding hazard."""

    definitions_by_id = {
        definition.definition_id: definition
        for definition in module.parsed_module.definitions
    }
    visible_definition_ids: set[str] = set()
    current_id: str | None = function_definition_id
    while current_id is not None:
        if current_id in visible_definition_ids:
            return False
        definition = definitions_by_id.get(current_id)
        if definition is None:
            return False
        visible_definition_ids.add(current_id)
        current_id = definition.parent_definition_id

    imports = tuple(
        reference
        for reference in module.parsed_module.imports
        if reference.scope.kind is ScopeOwnershipKind.MODULE
        or (
            reference.scope.kind is ScopeOwnershipKind.DEFINITION
            and reference.scope.definition_id in visible_definition_ids
        )
    )
    if not any(
        reference.module_path == "os"
        and reference.imported_name is None
        and reference.local_name == "os"
        for reference in imports
    ):
        return False
    if any(
        (
            reference.local_name == "os"
            and not (
                reference.module_path == "os"
                and reference.imported_name is None
            )
        )
        or reference.imported_name == "*"
        for reference in imports
    ):
        return False
    if any(
        definition.name == "os"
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
            binding.name == "os"
            or binding.kind is SymbolBindingKind.DYNAMIC_NAMESPACE
        )
        for binding in module.parsed_module.bindings
    )
