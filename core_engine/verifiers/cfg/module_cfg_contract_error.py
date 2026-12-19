"""Fail-closed validation for one module CFG collection."""

import re

from ...parsers import LanguageId
from .cfg_scope_coverage import CFGScopeCoverage
from .constants import CFG_SCHEMA_VERSION
from .function_cfg import FunctionCFG
from .function_cfg_contract_error import function_cfg_contract_error
from .function_cfg_order_key import function_cfg_order_key
from .module_cfg import ModuleCFG


def module_cfg_contract_error(graph: object) -> str | None:
    """Return the first module graph-contract violation, or None when valid."""

    if not isinstance(graph, ModuleCFG):
        return f"Expected ModuleCFG, got {type(graph).__name__}."
    if (
        graph.cfg_schema_version != CFG_SCHEMA_VERSION
        or not isinstance(graph.module_id, str)
        or not graph.module_id
        or "\x00" in graph.module_id
        or not isinstance(graph.path, str)
        or not graph.path
        or "\x00" in graph.path
        or not isinstance(graph.source_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", graph.source_sha256) is None
        or not isinstance(graph.language_id, LanguageId)
        or any(
            not isinstance(value, str) or not value or "\x00" in value
            for value in (
                graph.parser_name,
                graph.parser_version,
                graph.grammar_name,
                graph.grammar_version,
            )
        )
        or isinstance(graph.grammar_abi_version, bool)
        or not isinstance(graph.grammar_abi_version, int)
        or graph.grammar_abi_version < 0
        or not isinstance(graph.scope_coverage, CFGScopeCoverage)
        or graph.scope_coverage is not CFGScopeCoverage.FUNCTIONS_ONLY
        or not isinstance(graph.functions, tuple)
        or any(not isinstance(value, FunctionCFG) for value in graph.functions)
    ):
        return "Module CFG identity, provenance, or functions are malformed."
    for function in graph.functions:
        error = function_cfg_contract_error(function)
        if error is not None:
            return error
        if (
            function.module_id != graph.module_id
            or function.source_sha256 != graph.source_sha256
        ):
            return "Function CFG provenance does not match its module CFG."
    if graph.functions != tuple(sorted(graph.functions, key=function_cfg_order_key)):
        return "Module CFG functions must be in explicit deterministic order."
    definition_ids = tuple(value.definition_id for value in graph.functions)
    if len(definition_ids) != len(set(definition_ids)):
        return "Module CFG function definition identifiers must be unique."
    return None
