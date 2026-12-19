"""Fail-closed validation for one module taint collection."""

import re

from ...parsers import (
    CallExecutionKind,
    LanguageId,
    ProjectModule,
    ScopeOwnershipKind,
)
from ...parsers.parsed_module_contract_error import parsed_module_contract_error
from ..cfg import ModuleCFG
from ..cfg.module_cfg_contract_error import module_cfg_contract_error
from ..data_flow import ModuleDataFlow
from ..data_flow.module_data_flow_contract_error import (
    module_data_flow_contract_error,
)
from .constants import TAINT_SCHEMA_VERSION
from .function_taint import FunctionTaint
from .function_taint_contract_error import function_taint_contract_error
from .function_taint_order_key import function_taint_order_key
from .module_taint import ModuleTaint
from .module_taint_structure_contract_error import (
    module_taint_structure_contract_error,
)
from .taint_policy import TaintPolicy
from .taint_policy_contract_error import taint_policy_contract_error
from .taint_policy_sha256 import taint_policy_sha256
from .taint_scope_coverage import TaintScopeCoverage


def module_taint_contract_error(
    result: object,
    module: object,
    graph: object,
    data_flow: object,
    policy: object,
) -> str | None:
    """Return the first module-taint provenance or structure violation."""

    if not isinstance(result, ModuleTaint):
        return f"Expected ModuleTaint, got {type(result).__name__}."
    if not isinstance(module, ProjectModule):
        return f"Expected ProjectModule, got {type(module).__name__}."
    if not isinstance(graph, ModuleCFG):
        return f"Expected ModuleCFG, got {type(graph).__name__}."
    if not isinstance(data_flow, ModuleDataFlow):
        return f"Expected ModuleDataFlow, got {type(data_flow).__name__}."
    if not isinstance(policy, TaintPolicy):
        return f"Expected TaintPolicy, got {type(policy).__name__}."
    structure_error = module_taint_structure_contract_error(result, policy)
    if structure_error is not None:
        return structure_error
    graph_error = module_cfg_contract_error(graph)
    if graph_error is not None:
        return f"Supplied ModuleCFG is invalid: {graph_error}"
    data_flow_error = module_data_flow_contract_error(data_flow, graph)
    if data_flow_error is not None:
        return f"Supplied ModuleDataFlow is invalid: {data_flow_error}"
    policy_error = taint_policy_contract_error(policy)
    if policy_error is not None:
        return f"Supplied TaintPolicy is invalid: {policy_error}"
    parsed_error = parsed_module_contract_error(
        module.parsed_module,
        graph.language_id,
        expected_path=graph.path,
        expected_sha256=graph.source_sha256,
    )
    if parsed_error is not None:
        return f"Supplied ParsedModule is invalid: {parsed_error}"
    parsed = module.parsed_module
    if (
        result.taint_schema_version != TAINT_SCHEMA_VERSION
        or result.data_flow_schema_version != data_flow.data_flow_schema_version
        or result.cfg_schema_version != graph.cfg_schema_version
    ):
        return "Module taint schema provenance is malformed."
    if (
        not isinstance(result.module_id, str)
        or not result.module_id
        or "\x00" in result.module_id
        or not isinstance(result.path, str)
        or not result.path
        or "\x00" in result.path
        or not isinstance(result.source_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", result.source_sha256) is None
        or not isinstance(result.language_id, LanguageId)
    ):
        return "Module taint identity fields are malformed."
    if (
        result.module_id != module.module_id
        or result.module_id != graph.module_id
        or result.module_id != data_flow.module_id
        or result.path != parsed.path
        or result.path != graph.path
        or result.path != data_flow.path
    ):
        return "Module taint module or path provenance is malformed."
    if (
        result.source_sha256 != parsed.source_sha256
        or result.source_sha256 != graph.source_sha256
        or result.source_sha256 != data_flow.source_sha256
        or result.language_id is not parsed.language_id
        or result.language_id is not graph.language_id
        or result.language_id is not data_flow.language_id
    ):
        return "Module taint source or language provenance is malformed."
    if (
        result.parser_name != parsed.parser_name
        or result.parser_name != graph.parser_name
        or result.parser_name != data_flow.parser_name
        or result.parser_version != parsed.parser_version
        or result.parser_version != graph.parser_version
        or result.parser_version != data_flow.parser_version
    ):
        return "Module taint parser provenance is malformed."
    if (
        result.grammar_name != parsed.grammar_name
        or result.grammar_name != graph.grammar_name
        or result.grammar_name != data_flow.grammar_name
        or result.grammar_version != parsed.grammar_version
        or result.grammar_version != graph.grammar_version
        or result.grammar_version != data_flow.grammar_version
        or isinstance(result.grammar_abi_version, bool)
        or not isinstance(result.grammar_abi_version, int)
        or result.grammar_abi_version != parsed.grammar_abi_version
        or result.grammar_abi_version != graph.grammar_abi_version
        or result.grammar_abi_version != data_flow.grammar_abi_version
    ):
        return "Module taint grammar provenance is malformed."
    if (
        result.policy_id != policy.policy_id
        or result.policy_version != policy.policy_version
        or not isinstance(result.policy_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", result.policy_sha256) is None
        or result.policy_sha256 != taint_policy_sha256(policy)
        or result.scope_coverage
        not in {
            TaintScopeCoverage.FUNCTION_LOCAL_VALUES_STATIC_CALL_PATHS,
            TaintScopeCoverage.FUNCTION_LOCAL_DYNAMIC_CODE_SINK_PREFIX_PATHS,
        }
        or not isinstance(result.functions, tuple)
        or any(not isinstance(value, FunctionTaint) for value in result.functions)
    ):
        return "Module taint policy, coverage, or function tuple is malformed."
    data_flow_by_id = {value.definition_id: value for value in data_flow.functions}
    for value in result.functions:
        function_data_flow = data_flow_by_id.get(value.definition_id)
        if function_data_flow is None:
            return "Module taint references a function absent from data flow."
        error = function_taint_contract_error(
            value,
            function_data_flow,
            policy,
            result.scope_coverage,
        )
        if error is not None:
            return error
    if result.functions != tuple(
        sorted(result.functions, key=function_taint_order_key)
    ):
        return "Function taint results must be explicitly ordered."
    result_ids = tuple(value.definition_id for value in result.functions)
    data_flow_ids = tuple(value.definition_id for value in data_flow.functions)
    if result_ids != data_flow_ids or len(result_ids) != len(set(result_ids)):
        return "Module taint must cover each data-flow function exactly once."
    runtime_calls = {
        (
            call.scope.definition_id,
            call.span,
            call.target_path,
        )
        for call in parsed.calls
        if call.execution_kind is CallExecutionKind.RUNTIME
        and call.scope.kind is ScopeOwnershipKind.DEFINITION
        and call.scope.definition_id is not None
        and call.target_path is not None
    }
    for function in result.functions:
        for flow in function.flows:
            if (
                function.definition_id,
                flow.source_span,
                flow.source_target_path,
            ) not in runtime_calls or (
                function.definition_id,
                flow.sink_span,
                flow.sink_target_path,
            ) not in runtime_calls:
                return "Taint flow endpoint is absent from runtime parser IR."
    if (
        result.scope_coverage
        is TaintScopeCoverage.FUNCTION_LOCAL_DYNAMIC_CODE_SINK_PREFIX_PATHS
    ):
        sink_target_spans = {
            call.target_span
            for call in parsed.calls
            if call.execution_kind is CallExecutionKind.RUNTIME
            and call.scope.kind is ScopeOwnershipKind.DEFINITION
            and call.target_path in policy.sink_call_targets
        }
        if any(
            unsupported.syntax_kind == "dynamic_namespace"
            and unsupported.span not in sink_target_spans
            for function_flow in data_flow.functions
            for unsupported in function_flow.unsupported
        ):
            return "Scoped code-sink taint suppressed unrelated data-flow uncertainty."
    return None
