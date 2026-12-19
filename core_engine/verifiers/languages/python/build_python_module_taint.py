"""Build bounded Python local taint from immutable upstream contracts."""

from ....exceptions import (
    TaintAnalysisError,
    VerifierContractError,
    VerifierResourceLimitError,
)
from ....parsers import (
    CallExecutionKind,
    CallReference,
    LanguageId,
    ProjectModule,
    ScopeOwnershipKind,
)
from ....parsers.file_snapshot_contract_error import file_snapshot_contract_error
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....parsers.parsed_module_contract_error import parsed_module_contract_error
from ....validation import FileSnapshot
from ...cfg import ModuleCFG, validate_module_cfg
from ...data_flow import ModuleDataFlow, validate_module_data_flow
from ...taint import (
    FunctionTaint,
    ModuleTaint,
    TaintPolicy,
    TaintScopeCoverage,
    taint_policy_sha256,
    validate_module_taint,
    validate_taint_policy,
)
from ...taint.constants import TAINT_SCHEMA_VERSION
from ...taint.function_taint_order_key import function_taint_order_key
from ...taint.limits import (
    MAX_FUNCTIONS_PER_TAINT_MODULE,
    MAX_TAINT_FACTS_PER_MODULE,
)
from .build_python_function_taint import build_python_function_taint
from .python_function_nodes import python_function_nodes
from .python_taint_call_order_key import python_taint_call_order_key


def build_python_module_taint(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    policy: TaintPolicy,
) -> ModuleTaint:
    """Reparse pinned snapshot bytes and let no native syntax object escape."""

    snapshot_error = file_snapshot_contract_error(snapshot)
    if snapshot_error is not None:
        raise VerifierContractError(
            "Python taint received an invalid immutable snapshot.",
            snapshot_error,
        )
    if not isinstance(module, ProjectModule):
        raise VerifierContractError("Python taint received an invalid module.")
    parsed_error = parsed_module_contract_error(
        module.parsed_module,
        LanguageId.PYTHON,
        expected_path=snapshot.path,
        expected_sha256=snapshot.sha256,
        expected_size_bytes=snapshot.size_bytes,
    )
    if parsed_error is not None:
        raise VerifierContractError(
            "Python taint input does not match parser provenance.",
            parsed_error,
        )
    validate_module_cfg(graph)
    validate_module_data_flow(data_flow, graph)
    validate_taint_policy(policy)
    parsed = module.parsed_module
    if (
        graph.module_id != module.module_id
        or data_flow.module_id != module.module_id
        or graph.path != snapshot.path
        or data_flow.path != snapshot.path
        or graph.source_sha256 != snapshot.sha256
        or data_flow.source_sha256 != snapshot.sha256
        or graph.language_id is not LanguageId.PYTHON
        or data_flow.language_id is not LanguageId.PYTHON
        or graph.parser_name != parsed.parser_name
        or data_flow.parser_name != parsed.parser_name
        or graph.parser_version != parsed.parser_version
        or data_flow.parser_version != parsed.parser_version
        or graph.grammar_name != parsed.grammar_name
        or data_flow.grammar_name != parsed.grammar_name
        or graph.grammar_version != parsed.grammar_version
        or data_flow.grammar_version != parsed.grammar_version
        or graph.grammar_abi_version != parsed.grammar_abi_version
        or data_flow.grammar_abi_version != parsed.grammar_abi_version
    ):
        raise VerifierContractError(
            "Python taint inputs do not share pinned source provenance."
        )
    language = load_python_language()
    tree = parse_valid_python_tree(snapshot.content, snapshot.path, language)
    syntax_by_span = {
        (node.start_byte, node.end_byte): node
        for node in python_function_nodes(tree.root_node)
    }
    runtime_calls_by_definition: dict[str, list[CallReference]] = {}
    for call in parsed.calls:
        if (
            call.execution_kind is CallExecutionKind.RUNTIME
            and call.scope.kind is ScopeOwnershipKind.DEFINITION
            and call.scope.definition_id is not None
            and call.target_path is not None
        ):
            runtime_calls_by_definition.setdefault(
                call.scope.definition_id,
                [],
            ).append(call)
    source_targets = frozenset(policy.source_call_targets)
    sink_targets = frozenset(policy.sink_call_targets)
    if len(data_flow.functions) > MAX_FUNCTIONS_PER_TAINT_MODULE:
        raise VerifierResourceLimitError(
            "Python taint function budget exceeded.",
            f"Limit: {MAX_FUNCTIONS_PER_TAINT_MODULE}.",
        )
    functions: list[FunctionTaint] = []
    aggregate_facts = 0
    graph_by_id = {value.definition_id: value for value in graph.functions}
    for function_data_flow in data_flow.functions:
        function_graph = graph_by_id[function_data_flow.definition_id]
        function_node = syntax_by_span.get(
            (
                function_data_flow.span.start_byte,
                function_data_flow.span.end_byte,
            )
        )
        if function_node is None:
            raise TaintAnalysisError(
                "Data-flow function has no matching Python syntax node.",
                f"Definition: {function_data_flow.definition_id}.",
            )
        runtime_calls = tuple(
            runtime_calls_by_definition.get(function_data_flow.definition_id, ())
        )
        source_calls = tuple(
            sorted(
                (call for call in runtime_calls if call.target_path in source_targets),
                key=python_taint_call_order_key,
            )
        )
        sink_calls = tuple(
            sorted(
                (call for call in runtime_calls if call.target_path in sink_targets),
                key=python_taint_call_order_key,
            )
        )
        function_result = build_python_function_taint(
            function_node,
            function_graph,
            function_data_flow,
            policy,
            source_calls,
            sink_calls,
        )
        aggregate_facts += len(function_result.flows) + len(function_result.unsupported)
        if aggregate_facts > MAX_TAINT_FACTS_PER_MODULE:
            raise VerifierResourceLimitError(
                "Python taint aggregate fact budget exceeded.",
                f"Limit: {MAX_TAINT_FACTS_PER_MODULE}.",
            )
        functions.append(function_result)
    result = ModuleTaint(
        taint_schema_version=TAINT_SCHEMA_VERSION,
        data_flow_schema_version=data_flow.data_flow_schema_version,
        cfg_schema_version=graph.cfg_schema_version,
        module_id=module.module_id,
        path=snapshot.path,
        source_sha256=snapshot.sha256,
        language_id=LanguageId.PYTHON,
        parser_name=parsed.parser_name,
        parser_version=parsed.parser_version,
        grammar_name=parsed.grammar_name,
        grammar_version=parsed.grammar_version,
        grammar_abi_version=parsed.grammar_abi_version,
        policy_id=policy.policy_id,
        policy_version=policy.policy_version,
        policy_sha256=taint_policy_sha256(policy),
        scope_coverage=TaintScopeCoverage.FUNCTION_LOCAL_VALUES_STATIC_CALL_PATHS,
        functions=tuple(sorted(functions, key=function_taint_order_key)),
    )
    validate_module_taint(result, module, graph, data_flow, policy)
    return result
