"""Contract validation for InterproceduralReturnTaintFlow."""

from ...parsers import SourceSpan
from .interprocedural_return_taint_completeness import (
    InterproceduralReturnTaintCompleteness,
)
from .interprocedural_return_taint_flow import InterproceduralReturnTaintFlow
from .interprocedural_return_taint_flow_id import (
    interprocedural_return_taint_flow_id,
)


def interprocedural_return_taint_flow_contract_error(
    flow: InterproceduralReturnTaintFlow,
) -> str | None:
    """Validate that InterproceduralReturnTaintFlow obeys contract and digest rules."""

    if not isinstance(flow.flow_id, str) or not flow.flow_id:
        return "InterproceduralReturnTaintFlow flow_id must be a non-empty string."
    if not isinstance(flow.seed_id, str) or not flow.seed_id:
        return "InterproceduralReturnTaintFlow seed_id must be a non-empty string."
    if not isinstance(flow.caller_module_id, str) or not flow.caller_module_id:
        return "InterproceduralReturnTaintFlow caller_module_id must be a non-empty string."
    if not isinstance(flow.caller_definition_id, str) or not flow.caller_definition_id:
        return "InterproceduralReturnTaintFlow caller_definition_id must be a non-empty string."
    if (
        not isinstance(flow.caller_source_sha256, str)
        or len(flow.caller_source_sha256) != 64
    ):
        return "InterproceduralReturnTaintFlow caller_source_sha256 must be a 64-char SHA-256 hex string."
    if not isinstance(flow.caller_call_value_id, str) or not flow.caller_call_value_id:
        return "InterproceduralReturnTaintFlow caller_call_value_id must be a non-empty string."
    if flow.target_variable_name is not None and not isinstance(
        flow.target_variable_name, str
    ):
        return "InterproceduralReturnTaintFlow target_variable_name must be a string or None."
    if not isinstance(flow.target_span, SourceSpan):
        return "InterproceduralReturnTaintFlow target_span must be a SourceSpan."
    if not isinstance(flow.sink_kind, str) or not flow.sink_kind:
        return "InterproceduralReturnTaintFlow sink_kind must be a non-empty string."
    if not isinstance(flow.completeness, InterproceduralReturnTaintCompleteness):
        return "InterproceduralReturnTaintFlow completeness must be an InterproceduralReturnTaintCompleteness member."

    expected_id = interprocedural_return_taint_flow_id(
        flow.seed_id,
        flow.caller_module_id,
        flow.caller_definition_id,
        flow.caller_source_sha256,
        flow.caller_call_value_id,
        flow.target_variable_name,
        flow.target_span,
        flow.sink_kind,
    )
    if flow.flow_id != expected_id:
        return (
            f"InterproceduralReturnTaintFlow flow_id does not match computed digest: "
            f"expected {expected_id!r}, got {flow.flow_id!r}."
        )
    return None
