"""Derive local import bindings for one Python function."""

from ....parsers import ProjectModule, ScopeOwnershipKind
from .python_function_redirected_names import python_function_redirected_names


def python_function_import_names(
    module: ProjectModule,
    definition_id: str,
) -> frozenset[str]:
    """Return explicit parser-normalized import names owned by the function."""

    redirected_names = python_function_redirected_names(module, definition_id)
    return frozenset(
        reference.local_name
        for reference in module.parsed_module.imports
        if reference.local_name is not None
        and reference.scope.kind is ScopeOwnershipKind.DEFINITION
        and reference.scope.definition_id == definition_id
        and reference.local_name not in redirected_names
    )
