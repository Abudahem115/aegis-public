"""Build one immutable function CFG while its syntax Tree is alive."""

from tree_sitter import Node

from ....exceptions import CFGConstructionError
from ....parsers import Definition, SourceSpan
from ...cfg import (
    CFGCompleteness,
    CFGEdgeKind,
    CFGNode,
    CFGNodeKind,
    FunctionCFG,
    validate_function_cfg,
)
from ...cfg.cfg_edge_order_key import cfg_edge_order_key
from ...cfg.cfg_node_order_key import cfg_node_order_key
from ...cfg.unsupported_control_flow_order_key import (
    unsupported_control_flow_order_key,
)
from .append_python_cfg_edge import append_python_cfg_edge
from .build_python_block import build_python_block
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_pending_edge import PythonPendingEdge
from .python_zero_width_span import python_zero_width_span


def build_python_function_cfg(
    module_id: str,
    source_sha256: str,
    definition: Definition,
    function_node: Node,
) -> FunctionCFG:
    """Normalize one live syntax node into copied, validated AEGis values."""

    if (
        function_node.start_byte != definition.span.start_byte
        or function_node.end_byte != definition.span.end_byte
    ):
        raise CFGConstructionError(
            "Python function syntax does not match parser definition provenance.",
            f"Definition: {definition.definition_id}.",
        )
    entry_id = f"{definition.definition_id}:cfg:entry"
    exit_id = f"{definition.definition_id}:cfg:exit"
    entry_span = python_zero_width_span(definition.span, at_end=False)
    exit_span = python_zero_width_span(definition.span, at_end=True)
    state = PythonCFGBuilderState(
        module_id=module_id,
        definition_id=definition.definition_id,
        source_sha256=source_sha256,
        exit_node_id=exit_id,
    )
    state.nodes.extend(
        (
            CFGNode(
                entry_id,
                CFGNodeKind.ENTRY,
                module_id,
                definition.definition_id,
                source_sha256,
                entry_span,
            ),
            CFGNode(
                exit_id,
                CFGNodeKind.EXIT,
                module_id,
                definition.definition_id,
                source_sha256,
                exit_span,
            ),
        )
    )
    body = function_node.child_by_field_name("body")
    if body is None:
        raise CFGConstructionError(
            "Pinned Python grammar omitted a required function body.",
            f"Definition: {definition.definition_id}.",
        )
    exits = build_python_block(
        state,
        body,
        (PythonPendingEdge(entry_id, CFGEdgeKind.NORMAL),),
    )
    for pending in exits:
        append_python_cfg_edge(
            state,
            pending.source_node_id,
            exit_id,
            pending.kind,
        )
    graph = FunctionCFG(
        module_id=module_id,
        definition_id=definition.definition_id,
        source_sha256=source_sha256,
        span=SourceSpan(
            definition.span.start_byte,
            definition.span.end_byte,
            definition.span.start_line,
            definition.span.start_column,
            definition.span.end_line,
            definition.span.end_column,
        ),
        entry_node_id=entry_id,
        exit_node_id=exit_id,
        completeness=(
            CFGCompleteness.COMPLETE
            if not state.unsupported
            else CFGCompleteness.PARTIAL
        ),
        nodes=tuple(sorted(state.nodes, key=cfg_node_order_key)),
        edges=tuple(sorted(state.edges, key=cfg_edge_order_key)),
        unsupported=tuple(
            sorted(state.unsupported, key=unsupported_control_flow_order_key)
        ),
    )
    validate_function_cfg(graph)
    return graph
