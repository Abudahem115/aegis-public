"""Immutable taint flow resulting from return-value propagation in caller."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .interprocedural_return_taint_completeness import (
    InterproceduralReturnTaintCompleteness,
)


@dataclass(frozen=True, slots=True)
class InterproceduralReturnTaintFlow:
    """Taint path inside caller resulting from seeded return expression."""

    flow_id: str
    seed_id: str
    caller_module_id: str
    caller_definition_id: str
    caller_source_sha256: str
    caller_call_value_id: str
    target_variable_name: str | None
    target_span: SourceSpan
    sink_kind: str
    completeness: InterproceduralReturnTaintCompleteness
