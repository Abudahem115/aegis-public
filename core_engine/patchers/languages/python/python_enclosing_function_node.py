"""Find the function a node belongs to, stopping at any other scope."""

from tree_sitter import Node

_OTHER_SCOPES = frozenset({"class_definition", "lambda", "module"})


def python_enclosing_function_node(node: Node) -> Node | None:
    """Return the innermost function_definition around node, or None."""

    current = node.parent
    while current is not None:
        if current.type == "function_definition":
            return current
        if current.type in _OTHER_SCOPES:
            return None
        current = current.parent
    return None
