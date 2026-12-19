"""Resolve one Python call using minimal scopes, imports, and definitions."""

from collections.abc import Mapping

from .....exceptions import InvalidProjectModuleError
from ....ir import CallReference, ScopeOwnershipKind, SymbolBindingKind
from ....linking import (
    CallGraphEdge,
    CallResolutionReason,
    CallResolutionStatus,
    DefinitionLocation,
    ProjectModule,
)
from .python_module_index import PythonModuleIndex
from .resolve_python_import_reference import resolve_python_import_reference
from .visible_python_bindings import visible_python_bindings


def resolve_python_call(
    source_module: ProjectModule,
    call: CallReference,
    modules_by_id: Mapping[str, ProjectModule],
    module_index: PythonModuleIndex,
) -> CallGraphEdge:
    """Produce one resolved edge or one reasoned unresolved call fact."""

    caller_definition_id = (
        call.scope.definition_id
        if call.scope.kind is ScopeOwnershipKind.DEFINITION
        else None
    )
    caller_scope_id = (
        call.scope.scope_id if call.scope.kind is ScopeOwnershipKind.ANONYMOUS else None
    )
    if caller_definition_id is not None and all(
        definition.definition_id != caller_definition_id
        for definition in source_module.parsed_module.definitions
    ):
        raise InvalidProjectModuleError(
            "Call references an unknown owning definition.",
            f"Module {source_module.module_id!r}, definition {caller_definition_id!r}.",
        )
    if call.scope.kind is ScopeOwnershipKind.DEFERRED:
        return CallGraphEdge(
            caller_module_id=source_module.module_id,
            caller_definition_id=None,
            caller_scope_id=None,
            call=call,
            status=CallResolutionStatus.UNRESOLVED,
            reason=CallResolutionReason.DEFERRED_SCOPE,
            callee=None,
        )
    if call.target_path is None:
        return CallGraphEdge(
            caller_module_id=source_module.module_id,
            caller_definition_id=caller_definition_id,
            caller_scope_id=caller_scope_id,
            call=call,
            status=CallResolutionStatus.UNRESOLVED,
            reason=CallResolutionReason.DYNAMIC_TARGET,
            callee=None,
        )

    visible = visible_python_bindings(
        call.target_path[0],
        call,
        module_index,
    )
    if visible.symbols:
        if any(
            symbol.kind is SymbolBindingKind.DYNAMIC_NAMESPACE
            for symbol in visible.symbols
        ):
            reason = CallResolutionReason.DYNAMIC_NAMESPACE_UNRESOLVED
        elif any(
            symbol.kind
            in {
                SymbolBindingKind.GLOBAL_DIRECTIVE,
                SymbolBindingKind.NONLOCAL_DIRECTIVE,
            }
            for symbol in visible.symbols
        ):
            reason = CallResolutionReason.INVALID_SCOPE_DIRECTIVE
        else:
            reason = CallResolutionReason.VALUE_BINDING_UNRESOLVED
        return CallGraphEdge(
            caller_module_id=source_module.module_id,
            caller_definition_id=caller_definition_id,
            caller_scope_id=caller_scope_id,
            call=call,
            status=CallResolutionStatus.UNRESOLVED,
            reason=reason,
            callee=None,
        )

    candidates: set[DefinitionLocation] = set()
    failure_reasons: set[CallResolutionReason] = set()
    success_reasons: set[CallResolutionReason] = set()
    for definition in visible.definitions:
        if len(call.target_path) == 1:
            candidates.add(
                DefinitionLocation(
                    module_id=source_module.module_id,
                    definition_id=definition.definition_id,
                    qualified_name=definition.qualified_name,
                )
            )
            success_reasons.add(CallResolutionReason.SAME_MODULE_DEFINITION)
        else:
            failure_reasons.add(CallResolutionReason.UNSUPPORTED_TARGET_SHAPE)
    for reference in visible.imports:
        resolution = resolve_python_import_reference(
            source_module,
            reference,
            call.target_path,
            modules_by_id,
        )
        candidates.update(resolution.candidates)
        if resolution.failure_reason is not None:
            failure_reasons.add(resolution.failure_reason)
        if resolution.success_reason is not None:
            success_reasons.add(resolution.success_reason)

    if len(candidates) == 1 and not failure_reasons and len(success_reasons) == 1:
        return CallGraphEdge(
            caller_module_id=source_module.module_id,
            caller_definition_id=caller_definition_id,
            caller_scope_id=caller_scope_id,
            call=call,
            status=CallResolutionStatus.RESOLVED,
            reason=next(iter(success_reasons)),
            callee=next(iter(candidates)),
        )
    if not candidates and len(failure_reasons) == 1:
        reason = next(iter(failure_reasons))
    elif candidates or failure_reasons:
        reason = CallResolutionReason.AMBIGUOUS_BINDING
    else:
        reason = CallResolutionReason.UNKNOWN_BINDING
    return CallGraphEdge(
        caller_module_id=source_module.module_id,
        caller_definition_id=caller_definition_id,
        caller_scope_id=caller_scope_id,
        call=call,
        status=CallResolutionStatus.UNRESOLVED,
        reason=reason,
        callee=None,
    )
