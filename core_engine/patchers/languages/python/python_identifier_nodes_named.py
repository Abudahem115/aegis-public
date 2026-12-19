"""Collect every identifier node with one exact name under a scope."""

from tree_sitter import Node


def python_identifier_nodes_named(scope: Node, name: bytes) -> list[Node]:
    """Return every identifier node under scope whose text is name."""

    found: list[Node] = []
    pending = [scope]
    while pending:
        node = pending.pop()
        if node.type == "identifier" and node.text == name:
            found.append(node)
        pending.extend(node.named_children)
    return found
