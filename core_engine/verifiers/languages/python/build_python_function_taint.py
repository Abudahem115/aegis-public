"""Build one bounded Python function taint result."""

from tree_sitter import Node

from ....exceptions import TaintAnalysisError, VerifierResourceLimitError
from ....parsers import CallReference
from ...cfg import FunctionCFG
from ...data_flow import DataFlowCompleteness, FunctionDataFlow
from ...taint import (
    FunctionTaint,
    TaintCompleteness,
    TaintPolicy,
    UnsupportedTaint,
    validate_function_taint,
)
from ...taint.limits import MAX_UNSUPPORTED_TAINT_PER_FUNCTION
from .build_python_taint_flows import build_python_taint_flows
from .extract_python_taint_syntax_facts import (
    extract_python_taint_syntax_facts,
)
from .python_taint_reachable_cfg_node_ids import (
    python_taint_reachable_cfg_node_ids,
)
from .solve_python_taint_definition_paths import (
    solve_python_taint_definition_paths,
)


def build_python_function_taint(
    function_node: Node,
    graph: FunctionCFG,
    data_flow: FunctionDataFlow,
    policy: TaintPolicy,
    source_calls: tuple[CallReference, ...],
    sink_calls: tuple[CallReference, ...],
) -> FunctionTaint:
    """Analyze complete upstream flow and preserve every uncertainty."""

    if (
        function_node.start_byte != data_flow.span.start_byte
        or function_node.end_byte != data_flow.span.end_byte
    ):
        raise TaintAnalysisError(
            "Python function syntax does not match data-flow provenance.",
            f"Definition: {data_flow.definition_id}.",
        )
    if data_flow.completeness is not DataFlowCompleteness.COMPLETE:
        result = FunctionTaint(
            module_id=data_flow.module_id,
            definition_id=data_flow.definition_id,
            source_sha256=data_flow.source_sha256,
            span=data_flow.span,
            completeness=TaintCompleteness.PARTIAL,
            flows=(),
            unsupported=(
                UnsupportedTaint(
                    "upstream_data_flow_partial",
                    data_flow.span,
                    "Partial reaching definitions were not treated as complete taint evidence.",
                ),
            ),
        )
        validate_function_taint(result, data_flow, policy)
        return result
    relevant_spans = frozenset(call.span for call in source_calls + sink_calls)
    syntax = extract_python_taint_syntax_facts(
        function_node,
        graph,
        relevant_spans,
    )
    copied_spans = frozenset(value.call_span for value in syntax.calls)
    if copied_spans != relevant_spans:
        raise TaintAnalysisError(
            "Parser IR calls do not match live Python taint syntax.",
            f"Definition: {data_flow.definition_id}.",
        )
    definition_paths = solve_python_taint_definition_paths(
        data_flow,
        syntax,
        source_calls,
    )
    flows = build_python_taint_flows(
        data_flow,
        syntax,
        source_calls,
        sink_calls,
        definition_paths,
        python_taint_reachable_cfg_node_ids(graph),
    )
    # Nothing is deferred here any more. The transfer from an iterable to
    # its loop target used to be, and is now modeled: the syntax facts
    # describe `for name in values` as a binding of name from values, so
    # taint follows it like any other. A `for` whose parts the grammar does
    # not give up produces no ITERATION_TARGET definition to defer over.
    unsupported: tuple[UnsupportedTaint, ...] = ()
    if len(unsupported) > MAX_UNSUPPORTED_TAINT_PER_FUNCTION:
        raise VerifierResourceLimitError(
            "Python taint uncertainty budget exceeded.",
            f"Definition: {data_flow.definition_id}.",
        )
    result = FunctionTaint(
        module_id=data_flow.module_id,
        definition_id=data_flow.definition_id,
        source_sha256=data_flow.source_sha256,
        span=data_flow.span,
        completeness=(
            TaintCompleteness.COMPLETE if not unsupported else TaintCompleteness.PARTIAL
        ),
        flows=flows,
        unsupported=unsupported,
    )
    validate_function_taint(result, data_flow, policy)
    return result
