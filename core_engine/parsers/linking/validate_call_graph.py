"""Validate one language plugin's project call-graph result."""

from collections import Counter

from ...exceptions import InvalidProjectModuleError
from ..foundation import LanguageId
from ..ir import ScopeOwnershipKind
from .call_graph import CallGraph
from .call_graph_edge import CallGraphEdge
from .call_resolution_reason import CallResolutionReason
from .call_resolution_status import CallResolutionStatus
from .definition_location import DefinitionLocation
from .project_module import ProjectModule


def validate_call_graph(
    graph: CallGraph,
    modules: tuple[ProjectModule, ...],
    language_id: LanguageId,
) -> None:
    """Reject graph provenance, ownership, or target inconsistencies."""

    if not isinstance(graph, CallGraph) or graph.language_id is not language_id:
        raise InvalidProjectModuleError(
            "Language plugin returned an invalid call graph.",
            f"Expected a {language_id.value} CallGraph.",
        )
    modules_by_id = {module.module_id: module for module in modules}
    if (
        len(modules_by_id) != len(modules)
        or not isinstance(graph.module_ids, tuple)
        or any(not isinstance(module_id, str) for module_id in graph.module_ids)
        or len(graph.module_ids) != len(set(graph.module_ids))
        or set(graph.module_ids) != set(modules_by_id)
        or not isinstance(graph.edges, tuple)
    ):
        raise InvalidProjectModuleError(
            "Call graph module provenance does not match link input.",
            "Graph module IDs must identify every supplied module exactly once.",
        )
    expected_calls = Counter(
        (module.module_id, id(call))
        for module in modules
        for call in module.parsed_module.calls
    )
    actual_calls: Counter[tuple[str, int]] = Counter()
    resolved_reasons = {
        CallResolutionReason.SAME_MODULE_DEFINITION,
        CallResolutionReason.IMPORTED_DEFINITION,
        CallResolutionReason.IMPORTED_MODULE_DEFINITION,
    }
    for edge in graph.edges:
        if (
            not isinstance(edge, CallGraphEdge)
            or not isinstance(edge.caller_module_id, str)
            or edge.caller_module_id not in modules_by_id
            or not isinstance(edge.status, CallResolutionStatus)
            or not isinstance(edge.reason, CallResolutionReason)
        ):
            raise InvalidProjectModuleError(
                "Call graph contains an invalid edge contract.",
                f"Edge: {edge!r}.",
            )
        call_identity = (edge.caller_module_id, id(edge.call))
        if call_identity not in expected_calls:
            raise InvalidProjectModuleError(
                "Call graph edge does not reference the exact source-module IR fact.",
                f"Caller: {edge.caller_module_id!r}.",
            )
        actual_calls[call_identity] += 1
        expected_definition_id = (
            edge.call.scope.definition_id
            if edge.call.scope.kind is ScopeOwnershipKind.DEFINITION
            else None
        )
        expected_scope_id = (
            edge.call.scope.scope_id
            if edge.call.scope.kind is ScopeOwnershipKind.ANONYMOUS
            else None
        )
        if (
            edge.caller_definition_id != expected_definition_id
            or edge.caller_scope_id != expected_scope_id
        ):
            raise InvalidProjectModuleError(
                "Call graph edge has inconsistent caller ownership.",
                f"Caller: {edge.caller_module_id!r}.",
            )
        if (edge.status is CallResolutionStatus.RESOLVED) != (edge.callee is not None):
            raise InvalidProjectModuleError(
                "Call graph resolution state and callee disagree.",
                f"Caller: {edge.caller_module_id!r}.",
            )
        if edge.callee is not None and not isinstance(edge.callee, DefinitionLocation):
            raise InvalidProjectModuleError(
                "Call graph resolved edge has an invalid callee contract.",
                f"Caller: {edge.caller_module_id!r}.",
            )
        if edge.callee is not None and (
            not isinstance(edge.callee.module_id, str)
            or not edge.callee.module_id
            or "\x00" in edge.callee.module_id
            or not isinstance(edge.callee.definition_id, str)
            or not edge.callee.definition_id
            or "\x00" in edge.callee.definition_id
            or not isinstance(edge.callee.qualified_name, str)
            or not edge.callee.qualified_name
            or "\x00" in edge.callee.qualified_name
        ):
            raise InvalidProjectModuleError(
                "Call graph resolved edge has malformed callee identity.",
                f"Caller: {edge.caller_module_id!r}.",
            )
        if (edge.status is CallResolutionStatus.RESOLVED) != (
            edge.reason in resolved_reasons
        ):
            raise InvalidProjectModuleError(
                "Call graph resolution state and reason disagree.",
                f"Caller: {edge.caller_module_id!r}; reason: {edge.reason!r}.",
            )
        if edge.callee is not None:
            target_module = modules_by_id.get(edge.callee.module_id)
            if target_module is None or not any(
                definition.definition_id == edge.callee.definition_id
                and definition.qualified_name == edge.callee.qualified_name
                for definition in target_module.parsed_module.definitions
            ):
                raise InvalidProjectModuleError(
                    "Call graph callee does not reference project definition IR.",
                    f"Callee module: {edge.callee.module_id!r}.",
                )
    if actual_calls != expected_calls:
        raise InvalidProjectModuleError(
            "Call graph does not contain exactly one edge for every call.",
            "Plugin linkers cannot omit or duplicate parser call facts.",
        )
