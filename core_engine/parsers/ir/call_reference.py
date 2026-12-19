"""Language-neutral immutable call reference."""

from dataclasses import dataclass

from ..foundation import SourceSpan
from .call_execution_kind import CallExecutionKind
from .scope_ownership import ScopeOwnership


@dataclass(frozen=True, slots=True)
class CallReference:
    """One call site with an optional statically readable target path."""

    target_path: tuple[str, ...] | None
    scope: ScopeOwnership
    span: SourceSpan
    target_span: SourceSpan
    execution_kind: CallExecutionKind
