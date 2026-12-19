"""Find a `break` or `continue` that leaves a `try` for a loop outside it.

A `finally` is modeled as one shared block every way out of the `try` flows
through, and the ways out it knows are fallthrough, return and raise. A loop
jump that crosses the statement runs the `finally` and then lands at a loop
header or after a loop, which that shared block does not connect to. So the
statement is refused when one exists. A jump whose loop is itself inside the
`try` never crosses it and is fine, except from the loop's `else` clause, which
belongs to the enclosing loop.
"""

from tree_sitter import Node


def python_try_statement_has_escaping_loop_jump(node: Node) -> bool:
    """Return True when a break/continue in the statement targets an outer loop."""

    pending = list(node.named_children)
    while pending:
        current = pending.pop()
        if current.type in {"function_definition", "class_definition", "lambda"}:
            continue
        if current.type in {"break_statement", "continue_statement"}:
            return True
        if current.type in {"for_statement", "while_statement"}:
            pending.extend(
                child for child in current.named_children if child.type == "else_clause"
            )
            continue
        pending.extend(current.named_children)
    return False
