"""Fail-closed validation for one function taint result."""

import re

from ...parsers.source_span_is_within import source_span_is_within
from ..data_flow import DataFlowCompleteness, FunctionDataFlow, VariableDefinition
from .function_taint import FunctionTaint
from .limits import (
    MAX_TAINT_FLOWS_PER_FUNCTION,
    MAX_UNSUPPORTED_TAINT_PER_FUNCTION,
)
from .taint_completeness import TaintCompleteness
from .taint_flow import TaintFlow
from .taint_flow_order_key import taint_flow_order_key
from .taint_policy import TaintPolicy
from .taint_policy_contract_error import taint_policy_contract_error
from .taint_scope_coverage import TaintScopeCoverage
from .unsupported_taint import UnsupportedTaint
from .unsupported_taint_order_key import unsupported_taint_order_key


def function_taint_contract_error(
    result: object,
    data_flow: object,
    policy: object,
    scope_coverage: object = TaintScopeCoverage.FUNCTION_LOCAL_VALUES_STATIC_CALL_PATHS,
) -> str | None:
    """Return the first function-taint cross-contract violation."""

    if not isinstance(result, FunctionTaint):
        return f"Expected FunctionTaint, got {type(result).__name__}."
    if not isinstance(data_flow, FunctionDataFlow):
        return f"Expected FunctionDataFlow, got {type(data_flow).__name__}."
    if not isinstance(policy, TaintPolicy):
        return f"Expected TaintPolicy, got {type(policy).__name__}."
    if not isinstance(scope_coverage, TaintScopeCoverage):
        return f"Expected TaintScopeCoverage, got {type(scope_coverage).__name__}."
    policy_error = taint_policy_contract_error(policy)
    if policy_error is not None:
        return f"Supplied TaintPolicy is invalid: {policy_error}"
    if (
        not isinstance(result.module_id, str)
        or not result.module_id
        or "\x00" in result.module_id
        or not isinstance(result.definition_id, str)
        or not result.definition_id
        or "\x00" in result.definition_id
        or not isinstance(result.source_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", result.source_sha256) is None
        or result.module_id != data_flow.module_id
        or result.definition_id != data_flow.definition_id
        or result.source_sha256 != data_flow.source_sha256
        or not source_span_is_within(result.span, data_flow.span)
        or result.span != data_flow.span
        or not isinstance(result.completeness, TaintCompleteness)
        or not isinstance(data_flow.completeness, DataFlowCompleteness)
    ):
        return "Function taint identity, provenance, or span is malformed."
    if (
        not isinstance(result.flows, tuple)
        or len(result.flows) > MAX_TAINT_FLOWS_PER_FUNCTION
        or any(not isinstance(value, TaintFlow) for value in result.flows)
    ):
        return "Taint flows must be a bounded tuple of contract values."
    if not isinstance(data_flow.definitions, tuple) or any(
        not isinstance(value, VariableDefinition)
        or not isinstance(value.definition_id, str)
        or not value.definition_id
        or "\x00" in value.definition_id
        for value in data_flow.definitions
    ):
        return "Supplied data-flow definitions are malformed."
    definition_ids = {value.definition_id for value in data_flow.definitions}
    flow_ids: list[str] = []
    for value in result.flows:
        flow_ids.append(value.flow_id)
        if (
            not isinstance(value.flow_id, str)
            or not value.flow_id
            or "\x00" in value.flow_id
            or not isinstance(value.source_target_path, tuple)
            or not value.source_target_path
            or any(
                not isinstance(part, str) or not part or "\x00" in part
                for part in value.source_target_path
            )
            or not isinstance(value.sink_target_path, tuple)
            or not value.sink_target_path
            or any(
                not isinstance(part, str) or not part or "\x00" in part
                for part in value.sink_target_path
            )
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
                or definition_id not in definition_ids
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
        return "Taint flows and their identities must be unique and ordered."
    if (
        not isinstance(result.unsupported, tuple)
        or len(result.unsupported) > MAX_UNSUPPORTED_TAINT_PER_FUNCTION
        or any(not isinstance(value, UnsupportedTaint) for value in result.unsupported)
    ):
        return "Unsupported taint facts must be a bounded tuple."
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
        return "Unsupported taint facts must be unique and explicitly ordered."
    scoped_dynamic_code_prefix = (
        scope_coverage
        is TaintScopeCoverage.FUNCTION_LOCAL_DYNAMIC_CODE_SINK_PREFIX_PATHS
        and data_flow.completeness is DataFlowCompleteness.PARTIAL
        and bool(data_flow.unsupported)
        and all(
            item.syntax_kind == "dynamic_namespace" for item in data_flow.unsupported
        )
        and result.unsupported
        == tuple(
            UnsupportedTaint(
                syntax_kind="dynamic_code_sink_namespace_boundary",
                span=item.span,
                reason=(
                    "Dynamic code namespace effects remain outside the exact "
                    "candidate-prefix flow proof."
                ),
            )
            for item in data_flow.unsupported
        )
    )
    if (
        data_flow.completeness is not DataFlowCompleteness.COMPLETE
        and result.flows
        and not scoped_dynamic_code_prefix
    ):
        return "Partial upstream data flow may only expose scoped code-sink flows."
    expected_complete = (
        data_flow.completeness is DataFlowCompleteness.COMPLETE and not result.unsupported
    )
    if (result.completeness is TaintCompleteness.COMPLETE) != expected_complete:
        return "Taint completeness must agree with upstream and uncertainty."
    return None
