"""Structural validation for a function taint value without upstream CFG."""

import re

from ...parsers.source_span_is_within import source_span_is_within
from .function_taint import FunctionTaint
from .limits import (
    MAX_TAINT_FLOWS_PER_FUNCTION,
    MAX_UNSUPPORTED_TAINT_PER_FUNCTION,
)
from .module_taint import ModuleTaint
from .taint_completeness import TaintCompleteness
from .taint_flow import TaintFlow
from .taint_flow_order_key import taint_flow_order_key
from .taint_policy import TaintPolicy
from .unsupported_taint import UnsupportedTaint
from .unsupported_taint_order_key import unsupported_taint_order_key


def function_taint_structure_contract_error(
    result: object,
    module_taint: object,
    policy: object,
) -> str | None:
    """Return the first malformed self-contained function taint property."""

    if not isinstance(result, FunctionTaint):
        return f"Expected FunctionTaint, got {type(result).__name__}."
    if not isinstance(module_taint, ModuleTaint):
        return f"Expected ModuleTaint, got {type(module_taint).__name__}."
    if not isinstance(policy, TaintPolicy):
        return f"Expected TaintPolicy, got {type(policy).__name__}."
    if (
        not isinstance(result.module_id, str)
        or not result.module_id
        or "\x00" in result.module_id
        or result.module_id != module_taint.module_id
        or not isinstance(result.definition_id, str)
        or not result.definition_id
        or "\x00" in result.definition_id
        or not isinstance(result.source_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", result.source_sha256) is None
        or result.source_sha256 != module_taint.source_sha256
        or not source_span_is_within(result.span, result.span)
        or not isinstance(result.completeness, TaintCompleteness)
    ):
        return "Function taint identity, provenance, span, or status is malformed."
    if (
        not isinstance(result.flows, tuple)
        or len(result.flows) > MAX_TAINT_FLOWS_PER_FUNCTION
        or any(not isinstance(value, TaintFlow) for value in result.flows)
    ):
        return "Function taint flows must be a bounded tuple."
    flow_ids: list[str] = []
    for value in result.flows:
        flow_ids.append(value.flow_id)
        if (
            not isinstance(value.flow_id, str)
            or not value.flow_id
            or "\x00" in value.flow_id
            or value.source_target_path not in policy.source_call_targets
            or value.sink_target_path not in policy.sink_call_targets
            or not source_span_is_within(value.source_span, result.span)
            or not source_span_is_within(value.sink_span, result.span)
            or isinstance(value.sink_argument_index, bool)
            or not isinstance(value.sink_argument_index, int)
            or value.sink_argument_index < 0
            or not isinstance(value.definition_chain, tuple)
            or any(
                not isinstance(definition_id, str)
                or not definition_id
                or "\x00" in definition_id
                for definition_id in value.definition_chain
            )
            or len(value.definition_chain) != len(set(value.definition_chain))
        ):
            return "Function taint contains a malformed flow."
    if (
        result.flows != tuple(sorted(result.flows, key=taint_flow_order_key))
        or len(result.flows) != len(set(result.flows))
        or len(flow_ids) != len(set(flow_ids))
    ):
        return "Function taint flows and identities must be unique and ordered."
    if (
        not isinstance(result.unsupported, tuple)
        or len(result.unsupported) > MAX_UNSUPPORTED_TAINT_PER_FUNCTION
        or any(not isinstance(value, UnsupportedTaint) for value in result.unsupported)
    ):
        return "Function taint uncertainty must be a bounded tuple."
    for value in result.unsupported:
        if (
            not isinstance(value.syntax_kind, str)
            or not value.syntax_kind
            or "\x00" in value.syntax_kind
            or not isinstance(value.reason, str)
            or not value.reason
            or "\x00" in value.reason
            or not source_span_is_within(value.span, result.span)
        ):
            return "Function taint contains malformed uncertainty."
    if result.unsupported != tuple(
        sorted(result.unsupported, key=unsupported_taint_order_key)
    ) or len(result.unsupported) != len(set(result.unsupported)):
        return "Function taint uncertainty must be unique and ordered."
    if (result.completeness is TaintCompleteness.COMPLETE) != (not result.unsupported):
        return "Function taint completeness must agree with uncertainty."
    return None
