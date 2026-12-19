"""Reject deferred or replaced bodies before claiming normal-call entry."""

from tree_sitter import Node


def python_function_entry_prefix_limitation(function: Node) -> str | None:
    """A nested declaration's defaults are outer expressions, its body is not.

    Scan the whole owned function, including syntax after the selected call:
    even a later yield turns that whole function into a generator. Tree nodes
    remain private to the caller's existing parse session.
    """

    if any(child.type == "async" for child in function.children):
        return "async_function_entry_not_modeled"
    if function.parent is not None and function.parent.type == "decorated_definition":
        return "decorated_function_entry_not_modeled"
    body = function.child_by_field_name("body")
    if body is None:
        return "prefix_function_body_missing"
    pending = [body]
    while pending:
        node = pending.pop()
        if node.type == "yield":
            return "generator_function_entry_not_modeled"
        nested_body = (
            node.child_by_field_name("body")
            if node.type in {"function_definition", "class_definition", "lambda"}
            else None
        )
        pending.extend(
            reversed(
                tuple(child for child in node.named_children if child != nested_body)
            )
        )
    return None
