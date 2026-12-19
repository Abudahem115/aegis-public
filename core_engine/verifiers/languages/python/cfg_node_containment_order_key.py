"""Order candidate CFG nodes for one contained syntax fact."""

from ...cfg import CFGNode


def cfg_node_containment_order_key(node: CFGNode) -> tuple[int, int, str]:
    """Prefer the smallest, then earliest, deterministic containing node."""

    return (
        node.span.end_byte - node.span.start_byte,
        node.span.start_byte,
        node.node_id,
    )
