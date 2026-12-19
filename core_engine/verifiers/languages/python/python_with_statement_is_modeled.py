"""Decide whether one `with` statement is inside the modeled CFG slice.

A `with` is control flow only because of its context manager. `__exit__` runs
on every way out of the body, and when it returns a true value it swallows the
exception: control then continues after the statement on a path no ordinary
statement has. A graph without that path under-approximates, which is the
direction a fail-closed verifier must not err in, and deciding which managers
suppress is a question about arbitrary user code.

So the slice admits only the manager whose answer is fixed: the builtin `open`.
A file object's `__exit__` closes the file and returns None, never suppressing,
so the statement's control flow is exactly its header followed by its body.
Every item must be `open(...)` or `open(...) as name` with a plain name, the
statement must not be `async`, and the module must never rebind `open` -- a
local `def open`, an import of one, or any other mention that is not a call to
it or the attribute half of `io.open` refuses the statement, because then the
call is not the builtin and its manager is unknown.

`async with`, other managers, and tuple or attribute targets stay unsupported
exactly as before.
"""

from tree_sitter import Node

from .python_future_control_flow_kind import python_future_control_flow_kind


def python_with_statement_is_modeled(node: Node) -> bool:
    """Return True only for a non-async `with` over builtin `open` items."""

    if node.type != "with_statement" or any(child.type == "async" for child in node.children):
        return False
    clauses = [child for child in node.named_children if child.type == "with_clause"]
    if len(clauses) != 1 or node.child_by_field_name("body") is None:
        return False
    if python_future_control_flow_kind(clauses[0]) is not None:
        return False
    items = [child for child in clauses[0].named_children if child.type == "with_item"]
    if not items or len(items) != clauses[0].named_child_count:
        return False
    for item in items:
        value = item.child_by_field_name("value")
        call = value
        if value is not None and value.type == "as_pattern":
            call = value.named_children[0] if value.named_children else None
            target = value.child_by_field_name("alias")
            if (
                target is None
                or target.named_child_count != 1
                or target.named_children[0].type != "identifier"
            ):
                return False
        function = call.child_by_field_name("function") if call is not None and call.type == "call" else None
        if function is None or function.type != "identifier" or function.text != b"open":
            return False
    root = node
    while root.parent is not None:
        root = root.parent
    pending = [root]
    while pending:
        current = pending.pop()
        if current.type == "identifier" and current.text == b"open":
            parent = current.parent
            is_call = (
                parent is not None
                and parent.type == "call"
                and parent.child_by_field_name("function") == current
            )
            is_attribute = (
                parent is not None
                and parent.type == "attribute"
                and parent.child_by_field_name("attribute") == current
            )
            if not (is_call or is_attribute):
                return False
        pending.extend(current.named_children)
    return True
