"""Find the binding identifier at the left edge of one Python CST node."""

from tree_sitter import Node


def leftmost_identifier(node: Node) -> Node | None:
    """Return the first identifier in source order, if one exists."""

    pending = [node]
    while pending:
        current = pending.pop()
        if current.type == "identifier":
            return current
        pending.extend(reversed(current.named_children))
    return None
