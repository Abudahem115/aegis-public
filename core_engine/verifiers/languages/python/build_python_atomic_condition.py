"""Build one atomic Python truth test."""

from tree_sitter import Node

from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...cfg import CFGEdgeKind, CFGNodeKind
from .append_python_cfg_node import append_python_cfg_node
from .connect_python_pending_edges import connect_python_pending_edges
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_condition_exits import PythonConditionExits
from .python_pending_edge import PythonPendingEdge


def build_python_atomic_condition(
    state: PythonCFGBuilderState,
    node: Node,
    incoming: tuple[PythonPendingEdge, ...],
) -> PythonConditionExits:
    """Copy one truth-tested expression and expose both possible transfers."""

    node_id = append_python_cfg_node(
        state,
        CFGNodeKind.CONDITION,
        source_span_from_node(node),
    )
    connect_python_pending_edges(state, incoming, node_id)
    return PythonConditionExits(
        entry_node_id=node_id,
        true=(PythonPendingEdge(node_id, CFGEdgeKind.TRUE),),
        false=(PythonPendingEdge(node_id, CFGEdgeKind.FALSE),),
    )
