"""Detect whether one syntax statement contains a call expression."""

from tree_sitter import Node


def python_node_contains_call(node: Node) -> bool:
    """Walk named children synchronously within the owning Tree lifetime."""

    pending = [node]
    while pending:
        current = pending.pop()
        if current.type == "call":
            return True
        pending.extend(reversed(current.named_children))
    return False
