"""Build one explicit Python return transfer."""

from tree_sitter import Node

from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...cfg import CFGEdgeKind, CFGNodeKind
from .append_python_cfg_edge import append_python_cfg_edge
from .append_python_cfg_node import append_python_cfg_node
from .connect_python_pending_edges import connect_python_pending_edges
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_pending_edge import PythonPendingEdge


def build_python_return_statement(
    state: PythonCFGBuilderState,
    node: Node,
    incoming: tuple[PythonPendingEdge, ...],
) -> tuple[PythonPendingEdge, ...]:
    """Connect return directly to the function exit and end fallthrough."""

    node_id = append_python_cfg_node(
        state,
        CFGNodeKind.RETURN,
        source_span_from_node(node),
    )
    connect_python_pending_edges(state, incoming, node_id)
    append_python_cfg_edge(
        state,
        node_id,
        state.exit_node_id,
        CFGEdgeKind.RETURN,
    )
    return ()
