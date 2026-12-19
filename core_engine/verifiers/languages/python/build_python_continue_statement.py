"""Build one loop-owned Python continue transfer."""

from tree_sitter import Node

from ....exceptions import CFGConstructionError
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...cfg import CFGEdgeKind, CFGNodeKind
from .append_python_cfg_edge import append_python_cfg_edge
from .append_python_cfg_node import append_python_cfg_node
from .connect_python_pending_edges import connect_python_pending_edges
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_pending_edge import PythonPendingEdge


def build_python_continue_statement(
    state: PythonCFGBuilderState,
    node: Node,
    incoming: tuple[PythonPendingEdge, ...],
) -> tuple[PythonPendingEdge, ...]:
    """Transfer directly to the innermost loop's next evaluation point."""

    if not state.loop_stack:
        raise CFGConstructionError(
            "Python continue has no active loop context.",
            f"Byte: {node.start_byte}.",
        )
    node_id = append_python_cfg_node(
        state,
        CFGNodeKind.CONTINUE,
        source_span_from_node(node),
    )
    connect_python_pending_edges(state, incoming, node_id)
    append_python_cfg_edge(
        state,
        node_id,
        state.loop_stack[-1].continue_target_node_id,
        CFGEdgeKind.CONTINUE,
    )
    return ()
