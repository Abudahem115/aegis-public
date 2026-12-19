"""Locate Python function syntax nodes within one live Tree session."""

from tree_sitter import Node

from ....parsers.languages.python.node_source_order_key import node_source_order_key


def python_function_nodes(root: Node) -> tuple[Node, ...]:
    """Return source-ordered nodes for immediate in-session normalization only."""

    found: list[Node] = []
    pending = [root]
    while pending:
        current = pending.pop()
        if current.type == "function_definition":
            found.append(current)
        pending.extend(reversed(current.named_children))
    found.sort(key=node_source_order_key)
    return tuple(found)
