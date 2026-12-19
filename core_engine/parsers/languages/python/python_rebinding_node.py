"""Return the part of a construct that binds names, or None.

Only the binding half. Reading a whole statement for identifiers treats every
mention as a rebinding, and a single `RESPONSE += f"...{p}..."` then marks `p`
as rebound -- which is enough to make a receiver-identity resolution decline
every sample it was written for.
"""

from tree_sitter import Node

_WHOLE_NODE_BINDS = frozenset(
    {"delete_statement", "global_statement", "nonlocal_statement"}
)


def python_rebinding_node(node: Node) -> Node | None:
    """Return the binding part of node, or None when it binds nothing."""

    if node.type in _WHOLE_NODE_BINDS:
        return node
    if node.type in {"augmented_assignment", "for_statement", "for_in_clause"}:
        return node.child_by_field_name("left")
    if node.type in {"class_definition", "named_expression"}:
        return node.child_by_field_name("name")
    if node.type == "lambda":
        return node.child_by_field_name("parameters")
    if node.type == "as_pattern":
        return node.child_by_field_name("alias")
    return None
