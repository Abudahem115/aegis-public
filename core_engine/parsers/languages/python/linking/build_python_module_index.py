"""Build bounded lexical lookup tables for one Python module."""

from types import MappingProxyType

from ....ir import (
    Definition,
    ImportReference,
    ScopeOwnership,
    ScopeOwnershipKind,
    SymbolBinding,
)
from ....linking import ProjectModule
from .python_module_index import PythonModuleIndex


def build_python_module_index(project_module: ProjectModule) -> PythonModuleIndex:
    """Index normalized facts once so linking does not rescan them per call."""

    parsed_module = project_module.parsed_module
    module_scope = ScopeOwnership(
        kind=ScopeOwnershipKind.MODULE,
        definition_id=None,
        scope_id=None,
    )
    imports: dict[tuple[ScopeOwnership, str], list[ImportReference]] = {}
    definitions: dict[tuple[ScopeOwnership, str], list[Definition]] = {}
    bindings: dict[tuple[ScopeOwnership, str], list[SymbolBinding]] = {}
    for reference in parsed_module.imports:
        if reference.module_path == "__future__":
            continue
        binding_name = reference.local_name
        if reference.imported_name == "*":
            binding_name = "*"
        if binding_name is not None:
            imports.setdefault((reference.scope, binding_name), []).append(reference)
    for definition in parsed_module.definitions:
        owner = (
            ScopeOwnership(
                kind=ScopeOwnershipKind.DEFINITION,
                definition_id=definition.parent_definition_id,
                scope_id=None,
            )
            if definition.parent_definition_id is not None
            else module_scope
        )
        definitions.setdefault((owner, definition.name), []).append(definition)
    for binding in parsed_module.bindings:
        bindings.setdefault((binding.scope, binding.name), []).append(binding)
    return PythonModuleIndex(
        parsed_module=parsed_module,
        definitions_by_id=MappingProxyType(
            {
                definition.definition_id: definition
                for definition in parsed_module.definitions
            }
        ),
        anonymous_scopes_by_id=MappingProxyType(
            {scope.scope_id: scope for scope in parsed_module.anonymous_scopes}
        ),
        imports_by_scope_name=MappingProxyType(
            {key: tuple(values) for key, values in imports.items()}
        ),
        definitions_by_scope_name=MappingProxyType(
            {key: tuple(values) for key, values in definitions.items()}
        ),
        bindings_by_scope_name=MappingProxyType(
            {key: tuple(values) for key, values in bindings.items()}
        ),
    )
