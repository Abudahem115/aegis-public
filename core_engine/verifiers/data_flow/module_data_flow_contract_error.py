"""Fail-closed validation for one module data-flow collection."""

import re

from ...parsers import LanguageId
from ..cfg import ModuleCFG
from ..cfg.module_cfg_contract_error import module_cfg_contract_error
from .constants import DATA_FLOW_SCHEMA_VERSION
from .data_flow_scope_coverage import DataFlowScopeCoverage
from .function_data_flow import FunctionDataFlow
from .function_data_flow_contract_error import function_data_flow_contract_error
from .function_data_flow_order_key import function_data_flow_order_key
from .module_data_flow import ModuleDataFlow


def module_data_flow_contract_error(
    result: object,
    graph: object,
) -> str | None:
    """Return the first module data-flow or CFG cross-contract violation."""

    if not isinstance(result, ModuleDataFlow):
        return f"Expected ModuleDataFlow, got {type(result).__name__}."
    if not isinstance(graph, ModuleCFG):
        return f"Expected ModuleCFG, got {type(graph).__name__}."
    graph_error = module_cfg_contract_error(graph)
    if graph_error is not None:
        return f"Supplied ModuleCFG is invalid: {graph_error}"
    if (
        result.data_flow_schema_version != DATA_FLOW_SCHEMA_VERSION
        or result.cfg_schema_version != graph.cfg_schema_version
        or not isinstance(result.module_id, str)
        or not result.module_id
        or "\x00" in result.module_id
        or not isinstance(result.path, str)
        or not result.path
        or "\x00" in result.path
        or not isinstance(result.source_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", result.source_sha256) is None
        or not isinstance(result.language_id, LanguageId)
        or any(
            not isinstance(value, str) or not value or "\x00" in value
            for value in (
                result.parser_name,
                result.parser_version,
                result.grammar_name,
                result.grammar_version,
            )
        )
        or isinstance(result.grammar_abi_version, bool)
        or not isinstance(result.grammar_abi_version, int)
        or result.grammar_abi_version < 0
        or result.module_id != graph.module_id
        or result.path != graph.path
        or result.source_sha256 != graph.source_sha256
        or result.language_id is not graph.language_id
        or result.parser_name != graph.parser_name
        or result.parser_version != graph.parser_version
        or result.grammar_name != graph.grammar_name
        or result.grammar_version != graph.grammar_version
        or result.grammar_abi_version != graph.grammar_abi_version
        or result.scope_coverage is not DataFlowScopeCoverage.FUNCTION_LOCALS_ONLY
        or not isinstance(result.functions, tuple)
        or any(not isinstance(value, FunctionDataFlow) for value in result.functions)
    ):
        return "Module data-flow identity, provenance, or coverage is malformed."
    cfg_by_id = {value.definition_id: value for value in graph.functions}
    for value in result.functions:
        function_graph = cfg_by_id.get(value.definition_id)
        if function_graph is None:
            return "Module data flow references a function absent from its CFG."
        error = function_data_flow_contract_error(value, function_graph)
        if error is not None:
            return error
    if result.functions != tuple(
        sorted(result.functions, key=function_data_flow_order_key)
    ):
        return "Function data-flow results must be explicitly ordered."
    result_ids = tuple(value.definition_id for value in result.functions)
    graph_ids = tuple(value.definition_id for value in graph.functions)
    if result_ids != graph_ids or len(result_ids) != len(set(result_ids)):
        return "Module data flow must cover each CFG function exactly once."
    return None
