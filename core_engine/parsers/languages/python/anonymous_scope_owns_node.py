"""Apply Python evaluation rules to anonymous-scope ownership."""

from tree_sitter import Node


def anonymous_scope_owns_node(scope_node: Node, node: Node) -> bool:
    """Exclude expressions evaluated outside a lambda/comprehension scope."""

    if scope_node.type == "lambda":
        parameters = scope_node.child_by_field_name("parameters")
        return not (
            parameters is not None
            and parameters.start_byte <= node.start_byte
            and node.end_byte <= parameters.end_byte
        )
    first_clause = next(
        (child for child in scope_node.named_children if child.type == "for_in_clause"),
        None,
    )
    if first_clause is None:
        return True
    iterable = first_clause.child_by_field_name("right")
    return not (
        iterable is not None
        and iterable.start_byte <= node.start_byte
        and node.end_byte <= iterable.end_byte
    )
