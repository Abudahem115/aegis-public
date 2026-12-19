"""Map a live Python syntax node to its containing copied CFG node."""

from tree_sitter import Node

from ....exceptions import DataFlowConstructionError
from ...cfg import CFGNode, FunctionCFG
from .cfg_node_containment_order_key import cfg_node_containment_order_key


def cfg_node_for_syntax_node(
    graph: FunctionCFG,
    syntax_node: Node,
) -> CFGNode:
    """Choose the smallest non-entry/exit CFG span containing the syntax node."""

    candidates = tuple(
        node
        for node in graph.nodes
        if node.node_id not in {graph.entry_node_id, graph.exit_node_id}
        and node.span.start_byte <= syntax_node.start_byte
        and syntax_node.end_byte <= node.span.end_byte
    )
    if not candidates:
        raise DataFlowConstructionError(
            "Python syntax fact has no containing CFG node.",
            (
                f"Definition: {graph.definition_id}; "
                f"syntax byte: {syntax_node.start_byte}."
            ),
        )
    return min(candidates, key=cfg_node_containment_order_key)
