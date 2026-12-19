"""Check one exact source-owned runtime call before applying builtin semantics."""

from ....parsers import (
    CallExecutionKind,
    ProjectModule,
    ScopeOwnershipKind,
    SourceSpan,
)
from .python_builtin_name_is_trusted import python_builtin_name_is_trusted


def python_tracking_builtin_call_is_trusted(
    module: ProjectModule,
    definition_id: str,
    span: SourceSpan,
    target: tuple[str, ...],
    ignored_sink_namespace_spans: frozenset[SourceSpan] = frozenset(),
) -> bool:
    """Require exact lexical call ownership and reject aliases/namespace hazards."""

    if target not in {("input",), ("eval",), ("exec",)}:
        return False
    calls = tuple(
        call
        for call in module.parsed_module.calls
        if call.span == span
        and call.target_path == target
        and call.execution_kind is CallExecutionKind.RUNTIME
        and (
            (
                definition_id == "<module>"
                and call.scope.kind is ScopeOwnershipKind.MODULE
            )
            or (
                call.scope.kind is ScopeOwnershipKind.DEFINITION
                and call.scope.definition_id == definition_id
            )
        )
    )
    return len(calls) == 1 and python_builtin_name_is_trusted(
        module, definition_id, target[0], ignored_sink_namespace_spans
    )
