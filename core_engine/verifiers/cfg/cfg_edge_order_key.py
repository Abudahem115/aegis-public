"""Explicit identity ordering for immutable CFG edges."""

from .cfg_edge import CFGEdge


def cfg_edge_order_key(edge: CFGEdge) -> tuple[str, str, str]:
    """Order edges independently from construction container behavior."""

    return edge.source_node_id, edge.target_node_id, edge.kind.value
