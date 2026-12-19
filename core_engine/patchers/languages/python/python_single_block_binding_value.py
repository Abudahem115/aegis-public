"""The value of a name's only binding, when that binding dominates a use.

The name must be bound exactly once in the scope, by a plain assignment, in a
statement of the same block that holds (an ancestor of) the use, and before
it. Only then is the value at the use certainly that assignment's value.
"""

from tree_sitter import Node

from .python_identifier_binding_kind import python_identifier_binding_kind
from .python_identifier_nodes_named import python_identifier_nodes_named


def python_single_block_binding_value(scope: Node, name_node: Node, before: Node) -> Node | None:
    """Return the assigned value node, or None when the binding is not provably the one."""

    stores = [
        node
        for node in python_identifier_nodes_named(scope, name_node.text or b"")
        if python_identifier_binding_kind(node) is not None
    ]
    if len(stores) != 1 or python_identifier_binding_kind(stores[0]) != "assignment":
        return None
    assignment = stores[0].parent
    if assignment is None or assignment.parent is None or assignment.parent.type != "expression_statement":
        return None
    statement = assignment.parent
    block = statement.parent
    ancestor: Node | None = before
    while ancestor is not None and ancestor.parent != block:
        ancestor = ancestor.parent
    if block is None or ancestor is None or statement.end_byte > ancestor.start_byte:
        return None
    return assignment.child_by_field_name("right")
