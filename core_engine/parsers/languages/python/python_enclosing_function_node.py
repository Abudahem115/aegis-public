"""Return the definition whose local scope a node belongs to.

`scope_ownership_for_node` answers the same question as an identity a finding
can carry. This answers it as a node, because the two walkers beside it have to
compare one node's owner with another's and stop climbing at the boundary.

A `lambda` is a scope and a `class_definition` is not one for this purpose: a
name assigned in a class body is an attribute, not a local of the enclosing
function, so a class body ends the search with no owner rather than passing it
outward.
"""

from tree_sitter import Node

_SCOPE_TYPES = frozenset({"function_definition", "lambda"})


def python_enclosing_function_node(node: Node) -> Node | None:
    """Return the nearest enclosing function or lambda, or None."""

    current = node.parent
    while current is not None:
        if current.type in _SCOPE_TYPES:
            return current
        if current.type == "class_definition":
            return None
        current = current.parent
    return None
