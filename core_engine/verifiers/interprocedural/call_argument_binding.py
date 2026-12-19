"""Exact immutable argument-to-parameter evidence."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .call_argument_kind import CallArgumentKind
from .parameter_kind import ParameterKind


@dataclass(frozen=True, slots=True)
class CallArgumentBinding:
    """Connect one explicit caller value to one exact callee parameter."""

    binding_id: str
    call_edge_id: str
    call_site_id: str
    caller_module_id: str
    caller_definition_id: str | None
    callee_module_id: str
    callee_definition_id: str
    caller_source_sha256: str
    callee_source_sha256: str
    call_span: SourceSpan
    argument_kind: CallArgumentKind
    argument_position: int | None
    argument_name: str | None
    argument_span: SourceSpan
    argument_value_id: str
    parameter_id: str
    parameter_name: str
    parameter_kind: ParameterKind
    parameter_position: int
    parameter_span: SourceSpan
