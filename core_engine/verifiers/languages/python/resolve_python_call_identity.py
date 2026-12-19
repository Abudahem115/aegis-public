"""Resolve one parser call into a conservative Python runtime identity."""

import builtins
import sys

from ....parsers import (
    CallReference,
    ProjectModule,
    ScopeOwnershipKind,
    SymbolBindingKind,
)
from ....parsers.languages.python.python_resolved_call_targets import (
    PYTHON_SYNTHESIZED_CALL_TARGETS,
)
from .python_call_identity import PythonCallIdentity
from .python_call_identity_kind import PythonCallIdentityKind
from .python_call_scope_is_visible import python_call_scope_is_visible


def resolve_python_call_identity(
    module: ProjectModule,
    call: CallReference,
    project_module_ids: frozenset[str],
) -> PythonCallIdentity:
    """Resolve built-in, stdlib, project, external, or dynamic ownership."""

    if call.target_path is None:
        return PythonCallIdentity(
            PythonCallIdentityKind.DYNAMIC,
            None,
            "dynamic_call_target_not_resolved",
        )
    if call.target_path in PYTHON_SYNTHESIZED_CALL_TARGETS:
        # The parser resolved this path itself, so its identity is proven and
        # its canonical form is the path. Falling through would classify a
        # store or a return as an unbound call and report a coverage gap for
        # something the engine did not fail to resolve.
        return PythonCallIdentity(
            PythonCallIdentityKind.PARSER_RESOLVED,
            call.target_path,
            "parser_resolved_canonical_target",
        )
    raw_path = call.target_path
    root = raw_path[0]
    definitions_by_id = {
        definition.definition_id: definition
        for definition in module.parsed_module.definitions
    }
    visible_definition_ids: set[str] = set()
    if call.scope.kind is ScopeOwnershipKind.DEFINITION:
        current_id = call.scope.definition_id
        while current_id is not None:
            if current_id in visible_definition_ids:
                return PythonCallIdentity(
                    PythonCallIdentityKind.UNRESOLVED,
                    None,
                    "definition_scope_cycle",
                )
            definition = definitions_by_id.get(current_id)
            if definition is None:
                return PythonCallIdentity(
                    PythonCallIdentityKind.UNRESOLVED,
                    None,
                    "definition_scope_not_resolved",
                )
            visible_definition_ids.add(current_id)
            current_id = definition.parent_definition_id
    elif call.scope.kind not in {ScopeOwnershipKind.MODULE}:
        return PythonCallIdentity(
            PythonCallIdentityKind.UNRESOLVED,
            None,
            "anonymous_or_deferred_scope_identity_not_proven",
        )

    frozen_visible_ids = frozenset(visible_definition_ids)
    visible_imports = tuple(
        reference
        for reference in module.parsed_module.imports
        if python_call_scope_is_visible(
            reference.scope.kind,
            reference.scope.definition_id,
            frozen_visible_ids,
        )
        and (
            call.scope.kind is not ScopeOwnershipKind.MODULE
            or reference.span.start_byte <= call.span.start_byte
        )
    )
    if any(reference.imported_name == "*" for reference in visible_imports):
        return PythonCallIdentity(
            PythonCallIdentityKind.UNRESOLVED,
            None,
            "visible_star_import_prevents_identity_proof",
        )
    root_bindings = tuple(
        binding
        for binding in module.parsed_module.bindings
        if python_call_scope_is_visible(
            binding.scope.kind,
            binding.scope.definition_id,
            frozen_visible_ids,
        )
        and (
            binding.name == root
            or binding.kind is SymbolBindingKind.DYNAMIC_NAMESPACE
        )
        and (
            call.scope.kind is not ScopeOwnershipKind.MODULE
            or binding.span.start_byte < call.span.start_byte
        )
    )
    if root_bindings:
        return PythonCallIdentity(
            PythonCallIdentityKind.DYNAMIC,
            None,
            "visible_value_or_namespace_binding_prevents_identity_proof",
        )
    if any(
        definition.name == root
        and (
            definition.parent_definition_id is None
            or definition.parent_definition_id in visible_definition_ids
        )
        and (
            call.scope.kind is not ScopeOwnershipKind.MODULE
            or definition.span.start_byte < call.span.start_byte
        )
        for definition in module.parsed_module.definitions
    ):
        return PythonCallIdentity(
            PythonCallIdentityKind.PROJECT,
            raw_path,
            "visible_project_definition",
        )

    matching_imports = tuple(
        reference for reference in visible_imports if reference.local_name == root
    )
    if len(matching_imports) > 1:
        return PythonCallIdentity(
            PythonCallIdentityKind.UNRESOLVED,
            None,
            "multiple_visible_import_targets",
        )
    if len(matching_imports) == 1:
        reference = matching_imports[0]
        module_parts = tuple(
            part for part in reference.module_path.lstrip(".").split(".") if part
        )
        if not module_parts:
            return PythonCallIdentity(
                PythonCallIdentityKind.UNRESOLVED,
                None,
                "relative_import_target_not_resolved",
            )
        if reference.imported_name is None:
            canonical = (*module_parts, *raw_path[1:])
        else:
            canonical = (*module_parts, reference.imported_name, *raw_path[1:])
        if module_parts[0] == "builtins":
            builtin_path = canonical[1:]
            return PythonCallIdentity(
                PythonCallIdentityKind.BUILTIN,
                builtin_path or None,
                "canonical_builtins_import",
            )
        imported_module = ".".join(module_parts)
        is_project = imported_module in project_module_ids or any(
            module_id.startswith(f"{imported_module}.")
            for module_id in project_module_ids
        )
        if is_project:
            return PythonCallIdentity(
                PythonCallIdentityKind.PROJECT,
                canonical,
                "canonical_project_import",
            )
        if module_parts[0] in sys.stdlib_module_names:
            return PythonCallIdentity(
                PythonCallIdentityKind.STANDARD_LIBRARY,
                canonical,
                "canonical_standard_library_import",
            )
        return PythonCallIdentity(
            PythonCallIdentityKind.EXTERNAL,
            canonical,
            "external_dependency_source_not_present",
        )

    if len(raw_path) == 1 and hasattr(builtins, root):
        return PythonCallIdentity(
            PythonCallIdentityKind.BUILTIN,
            raw_path,
            "unshadowed_builtin_name",
        )
    return PythonCallIdentity(
        PythonCallIdentityKind.UNRESOLVED,
        None,
        "unbound_call_identity_not_proven",
    )
