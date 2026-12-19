"""Fail-closed validation for one function data-flow result."""

import re

from ...parsers.source_span_is_within import source_span_is_within
from ..cfg import CFGCompleteness, CFGNodeKind, FunctionCFG
from ..cfg.function_cfg_contract_error import function_cfg_contract_error
from .data_flow_completeness import DataFlowCompleteness
from .definition_kind import DefinitionKind
from .function_data_flow import FunctionDataFlow
from .limits import (
    MAX_DEFINITIONS_PER_FUNCTION,
    MAX_REACHING_EDGES_PER_FUNCTION,
    MAX_UNSUPPORTED_DATA_FLOW_PER_FUNCTION,
    MAX_USES_PER_FUNCTION,
)
from .reaching_definition import ReachingDefinition
from .reaching_definition_order_key import reaching_definition_order_key
from .unsupported_data_flow import UnsupportedDataFlow
from .unsupported_data_flow_order_key import unsupported_data_flow_order_key
from .variable_definition import VariableDefinition
from .variable_definition_order_key import variable_definition_order_key
from .variable_use import VariableUse
from .variable_use_order_key import variable_use_order_key


def function_data_flow_contract_error(
    result: object,
    graph: object,
) -> str | None:
    """Return the first data-flow or CFG cross-contract violation."""

    if not isinstance(result, FunctionDataFlow):
        return f"Expected FunctionDataFlow, got {type(result).__name__}."
    if not isinstance(graph, FunctionCFG):
        return f"Expected FunctionCFG, got {type(graph).__name__}."
    graph_error = function_cfg_contract_error(graph)
    if graph_error is not None:
        return f"Supplied FunctionCFG is invalid: {graph_error}"
    if (
        not isinstance(result.module_id, str)
        or not result.module_id
        or "\x00" in result.module_id
        or not isinstance(result.definition_id, str)
        or not result.definition_id
        or "\x00" in result.definition_id
        or not isinstance(result.source_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", result.source_sha256) is None
        or not source_span_is_within(result.span, graph.span)
        or result.span != graph.span
        or result.module_id != graph.module_id
        or result.definition_id != graph.definition_id
        or result.source_sha256 != graph.source_sha256
        or not isinstance(result.completeness, DataFlowCompleteness)
    ):
        return "Function data-flow identity, provenance, or span is malformed."
    if (
        not isinstance(result.definitions, tuple)
        or len(result.definitions) > MAX_DEFINITIONS_PER_FUNCTION
        or any(
            not isinstance(value, VariableDefinition) for value in result.definitions
        )
    ):
        return "Variable definitions must be a bounded tuple."
    nodes_by_id = {node.node_id: node for node in graph.nodes}
    for value in result.definitions:
        node = nodes_by_id.get(value.cfg_node_id)
        if (
            not isinstance(value.definition_id, str)
            or not value.definition_id
            or "\x00" in value.definition_id
            or not isinstance(value.name, str)
            or not value.name
            or "\x00" in value.name
            or not isinstance(value.kind, DefinitionKind)
            or node is None
            or not source_span_is_within(value.span, graph.span)
            or (
                value.kind in {DefinitionKind.PARAMETER, DefinitionKind.UNBOUND}
                and value.cfg_node_id != graph.entry_node_id
            )
            or (
                value.kind not in {DefinitionKind.PARAMETER, DefinitionKind.UNBOUND}
                and node.kind in {CFGNodeKind.ENTRY, CFGNodeKind.EXIT}
            )
        ):
            return "Data flow contains a malformed variable definition."
    if result.definitions != tuple(
        sorted(result.definitions, key=variable_definition_order_key)
    ):
        return "Variable definitions must be explicitly ordered."
    definition_ids = tuple(value.definition_id for value in result.definitions)
    definition_keys = tuple(
        (
            value.name,
            value.kind,
            value.cfg_node_id,
            value.span.start_byte,
            value.span.end_byte,
        )
        for value in result.definitions
    )
    if len(definition_ids) != len(set(definition_ids)) or len(definition_keys) != len(
        set(definition_keys)
    ):
        return "Variable definitions must have unique identities and facts."
    if (
        not isinstance(result.uses, tuple)
        or len(result.uses) > MAX_USES_PER_FUNCTION
        or any(not isinstance(value, VariableUse) for value in result.uses)
    ):
        return "Variable uses must be a bounded tuple."
    for value in result.uses:
        node = nodes_by_id.get(value.cfg_node_id)
        if (
            not isinstance(value.use_id, str)
            or not value.use_id
            or "\x00" in value.use_id
            or not isinstance(value.name, str)
            or not value.name
            or "\x00" in value.name
            or node is None
            or node.kind in {CFGNodeKind.ENTRY, CFGNodeKind.EXIT}
            or not source_span_is_within(value.span, graph.span)
        ):
            return "Data flow contains a malformed variable use."
    if result.uses != tuple(sorted(result.uses, key=variable_use_order_key)):
        return "Variable uses must be explicitly ordered."
    use_ids = tuple(value.use_id for value in result.uses)
    use_keys = tuple(
        (
            value.name,
            value.cfg_node_id,
            value.span.start_byte,
            value.span.end_byte,
        )
        for value in result.uses
    )
    if len(use_ids) != len(set(use_ids)) or len(use_keys) != len(set(use_keys)):
        return "Variable uses must have unique identities and facts."
    if (
        not isinstance(result.reaching_definitions, tuple)
        or len(result.reaching_definitions) > MAX_REACHING_EDGES_PER_FUNCTION
        or any(
            not isinstance(value, ReachingDefinition)
            for value in result.reaching_definitions
        )
    ):
        return "Reaching-definition relations must be a bounded tuple."
    if any(
        not isinstance(value.use_id, str)
        or not value.use_id
        or "\x00" in value.use_id
        or not isinstance(value.definition_id, str)
        or not value.definition_id
        or "\x00" in value.definition_id
        for value in result.reaching_definitions
    ):
        return "Data flow contains a malformed reaching-definition relation."
    if result.reaching_definitions != tuple(
        sorted(result.reaching_definitions, key=reaching_definition_order_key)
    ) or len(result.reaching_definitions) != len(set(result.reaching_definitions)):
        return "Reaching-definition relations must be unique and ordered."
    definitions_by_id = {value.definition_id: value for value in result.definitions}
    uses_by_id = {value.use_id: value for value in result.uses}
    for value in result.reaching_definitions:
        definition = definitions_by_id.get(value.definition_id)
        use = uses_by_id.get(value.use_id)
        if definition is None or use is None or definition.name != use.name:
            return "Data flow contains a dangling or cross-name reaching relation."
    if (
        not isinstance(result.unsupported, tuple)
        or len(result.unsupported) > MAX_UNSUPPORTED_DATA_FLOW_PER_FUNCTION
        or any(
            not isinstance(value, UnsupportedDataFlow) for value in result.unsupported
        )
    ):
        return "Unsupported data flow must be a tuple of contract values."
    for value in result.unsupported:
        if (
            not isinstance(value.syntax_kind, str)
            or not value.syntax_kind
            or "\x00" in value.syntax_kind
            or not isinstance(value.reason, str)
            or not value.reason
            or "\x00" in value.reason
            or not source_span_is_within(value.span, graph.span)
        ):
            return "Data flow contains malformed unsupported syntax."
    if result.unsupported != tuple(
        sorted(result.unsupported, key=unsupported_data_flow_order_key)
    ) or len(result.unsupported) != len(set(result.unsupported)):
        return "Unsupported data flow must be unique and explicitly ordered."
    unsupported_keys = {
        (value.syntax_kind, value.span.start_byte, value.span.end_byte)
        for value in result.unsupported
    }
    if any(
        (value.syntax_kind, value.span.start_byte, value.span.end_byte)
        not in unsupported_keys
        for value in graph.unsupported
    ):
        return "Every CFG uncertainty must propagate into data-flow uncertainty."
    expected_complete = (
        graph.completeness is CFGCompleteness.COMPLETE and not result.unsupported
    )
    if (result.completeness is DataFlowCompleteness.COMPLETE) != expected_complete:
        return "Data-flow completeness must agree with CFG and uncertainty facts."
    return None
