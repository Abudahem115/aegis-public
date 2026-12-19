"""Represent unsupported Python control flow as explicit partial analysis."""

from tree_sitter import Node

from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...cfg import CFGEdgeKind, CFGNodeKind, UnsupportedControlFlow
from .append_python_cfg_node import append_python_cfg_node
from .connect_python_pending_edges import connect_python_pending_edges
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_pending_edge import PythonPendingEdge


def record_python_unsupported_statement(
    state: PythonCFGBuilderState,
    node: Node,
    syntax_kind: str,
    incoming: tuple[PythonPendingEdge, ...],
) -> tuple[PythonPendingEdge, ...]:
    """Keep an explicit uncertainty node while preserving bounded fallthrough."""

    span = source_span_from_node(node)
    node_id = append_python_cfg_node(state, CFGNodeKind.UNSUPPORTED, span)
    connect_python_pending_edges(state, incoming, node_id)
    state.unsupported.append(
        UnsupportedControlFlow(
            syntax_kind=syntax_kind,
            span=span,
            reason="Control-flow semantics are outside Python CFG schema 0.1.0.",
        )
    )
    return (PythonPendingEdge(node_id, CFGEdgeKind.NORMAL),)
