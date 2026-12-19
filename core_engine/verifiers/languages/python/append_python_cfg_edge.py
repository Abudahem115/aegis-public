"""Append one bounded directed edge to Python CFG state."""

from ....exceptions import VerifierResourceLimitError
from ...cfg import CFGEdge, CFGEdgeKind
from ...cfg.limits import MAX_CFG_EDGES_PER_FUNCTION
from .python_cfg_builder_state import PythonCFGBuilderState


def append_python_cfg_edge(
    state: PythonCFGBuilderState,
    source_node_id: str,
    target_node_id: str,
    kind: CFGEdgeKind,
) -> None:
    """Record one explicit transfer without relying on mapping insertion order."""

    if len(state.edges) >= MAX_CFG_EDGES_PER_FUNCTION:
        raise VerifierResourceLimitError(
            "Python CFG edge budget exceeded.",
            f"Limit: {MAX_CFG_EDGES_PER_FUNCTION}; definition: {state.definition_id}.",
        )
    edge = CFGEdge(source_node_id, target_node_id, kind)
    if edge not in state.edges:
        state.edges.append(edge)
