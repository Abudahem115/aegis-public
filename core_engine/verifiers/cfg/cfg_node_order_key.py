"""Explicit source ordering for immutable CFG nodes."""

from .cfg_node import CFGNode
from .cfg_node_kind import CFGNodeKind


def cfg_node_order_key(node: CFGNode) -> tuple[int, int, int, str]:
    """Order nodes without relying on mapping or insertion behavior."""

    kind_order = (
        CFGNodeKind.ENTRY,
        CFGNodeKind.ITERATOR_INIT,
        CFGNodeKind.ITERATOR_NEXT,
        CFGNodeKind.CONDITION,
        CFGNodeKind.EXCEPT_DISPATCH,
        CFGNodeKind.STATEMENT,
        CFGNodeKind.CALL,
        CFGNodeKind.BREAK,
        CFGNodeKind.CONTINUE,
        CFGNodeKind.RETURN,
        CFGNodeKind.RAISE,
        CFGNodeKind.UNSUPPORTED,
        CFGNodeKind.EXIT,
    )
    return (
        node.span.start_byte,
        node.span.end_byte,
        kind_order.index(node.kind),
        node.node_id,
    )
