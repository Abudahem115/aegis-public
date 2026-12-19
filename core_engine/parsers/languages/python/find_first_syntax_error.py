"""Locate a deterministic first syntax error in a Tree-sitter CST."""

from tree_sitter import Node


def find_first_syntax_error(root: Node) -> Node | None:
    """Return the earliest error or missing node in depth-first source order."""

    pending = [root]
    while pending:
        node = pending.pop()
        if node.is_error or node.is_missing:
            return node
        pending.extend(reversed(node.children))
    return None
