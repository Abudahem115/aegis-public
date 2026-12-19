"""Candidate-prefix bridge over exact Python dynamic-code sink uncertainty."""

from dataclasses import replace

from ....exceptions import TaintAnalysisError
from ....parsers import (
    CallExecutionKind,
    CallReference,
    ProjectModule,
    ScopeOwnershipKind,
)
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...data_flow import DataFlowCompleteness, ModuleDataFlow
from ...rules.languages.python.python_dynamic_code_policy_ids import (
    PYTHON_DYNAMIC_CODE_BRIDGE_POLICY_IDS,
)
from ...taint import (
    FunctionTaint,
    ModuleTaint,
    TaintCompleteness,
    TaintPolicy,
    TaintScopeCoverage,
    UnsupportedTaint,
    validate_module_taint,
)
from .build_python_taint_flows import build_python_taint_flows
from .extract_python_taint_syntax_facts import extract_python_taint_syntax_facts
from .python_function_nodes import python_function_nodes
from .python_taint_call_order_key import python_taint_call_order_key
from .python_taint_reachable_cfg_node_ids import python_taint_reachable_cfg_node_ids
from .solve_python_taint_definition_paths import solve_python_taint_definition_paths


def bridge_python_dynamic_code_taint(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    policy: TaintPolicy,
    baseline: ModuleTaint,
) -> ModuleTaint:
    """Recover only pre-sink flows when every partial fact is that exact sink."""

    if policy.policy_id not in PYTHON_DYNAMIC_CODE_BRIDGE_POLICY_IDS:
        raise TaintAnalysisError(
            "Dynamic-code taint bridge received an unsupported policy.",
            f"Policy: {policy.policy_id}.",
        )
    language = load_python_language()
    tree = parse_valid_python_tree(snapshot.content, snapshot.path, language)
    syntax_by_span = {
        (node.start_byte, node.end_byte): node
        for node in python_function_nodes(tree.root_node)
    }
    parsed = module.parsed_module
    runtime_calls_by_definition: dict[str, list[CallReference]] = {}
    for call in parsed.calls:
        if (
            call.execution_kind is CallExecutionKind.RUNTIME
            and call.scope.kind is ScopeOwnershipKind.DEFINITION
            and call.scope.definition_id is not None
            and call.target_path is not None
        ):
            runtime_calls_by_definition.setdefault(call.scope.definition_id, []).append(
                call
            )
    graph_by_id = {item.definition_id: item for item in graph.functions}
    baseline_by_id = {item.definition_id: item for item in baseline.functions}
    functions: list[FunctionTaint] = []
    for function_flow in data_flow.functions:
        original = baseline_by_id[function_flow.definition_id]
        runtime_calls = tuple(runtime_calls_by_definition.get(original.definition_id, ()))
        source_calls = tuple(
            sorted(
                (
                    call
                    for call in runtime_calls
                    if call.target_path in policy.source_call_targets
                ),
                key=python_taint_call_order_key,
            )
        )
        sink_calls = tuple(
            sorted(
                (
                    call
                    for call in runtime_calls
                    if call.target_path in policy.sink_call_targets
                ),
                key=python_taint_call_order_key,
            )
        )
        sink_target_spans = {call.target_span for call in sink_calls}
        eligible = (
            function_flow.completeness is DataFlowCompleteness.PARTIAL
            and bool(function_flow.unsupported)
            and all(
                item.syntax_kind == "dynamic_namespace"
                and item.span in sink_target_spans
                for item in function_flow.unsupported
            )
        )
        if not eligible:
            functions.append(original)
            continue
        function_node = syntax_by_span.get(
            (function_flow.span.start_byte, function_flow.span.end_byte)
        )
        if function_node is None:
            raise TaintAnalysisError(
                "Dynamic-code bridge could not map the candidate function syntax."
            )
        function_graph = graph_by_id[function_flow.definition_id]
        relevant_spans = frozenset(
            call.span for call in source_calls + sink_calls
        )
        syntax = extract_python_taint_syntax_facts(
            function_node,
            function_graph,
            relevant_spans,
        )
        definition_paths = solve_python_taint_definition_paths(
            function_flow,
            syntax,
            source_calls,
        )
        flows = build_python_taint_flows(
            function_flow,
            syntax,
            source_calls,
            sink_calls,
            definition_paths,
            python_taint_reachable_cfg_node_ids(function_graph),
        )
        unsupported = tuple(
            UnsupportedTaint(
                syntax_kind="dynamic_code_sink_namespace_boundary",
                span=item.span,
                reason=(
                    "Dynamic code namespace effects remain outside the exact "
                    "candidate-prefix flow proof."
                ),
            )
            for item in function_flow.unsupported
        )
        functions.append(
            replace(
                original,
                completeness=TaintCompleteness.PARTIAL,
                flows=flows,
                unsupported=unsupported,
            )
        )
    bridged = replace(
        baseline,
        scope_coverage=(
            TaintScopeCoverage.FUNCTION_LOCAL_DYNAMIC_CODE_SINK_PREFIX_PATHS
        ),
        functions=tuple(functions),
    )
    validate_module_taint(bridged, module, graph, data_flow, policy)
    return bridged
