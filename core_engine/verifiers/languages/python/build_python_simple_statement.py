"""Build one sequential statement or call node."""

from tree_sitter import Node

from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...cfg import CFGEdgeKind, CFGNodeKind
from .append_python_cfg_node import append_python_cfg_node
from .connect_python_pending_edges import connect_python_pending_edges
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_node_contains_call import python_node_contains_call
from .python_pending_edge import PythonPendingEdge


def build_python_simple_statement(
    state: PythonCFGBuilderState,
    node: Node,
    incoming: tuple[PythonPendingEdge, ...],
) -> tuple[PythonPendingEdge, ...]:
    """Copy one sequential statement without retaining its syntax node."""

    kind = (
        CFGNodeKind.CALL if python_node_contains_call(node) else CFGNodeKind.STATEMENT
    )
    node_id = append_python_cfg_node(state, kind, source_span_from_node(node))
    connect_python_pending_edges(state, incoming, node_id)
    return (PythonPendingEdge(node_id, CFGEdgeKind.NORMAL),)
