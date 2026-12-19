"""Collect the local names one expression subtree reads.

Split out of `python_conditional_expression_arms` only because a file holds one
function here. It answers the question that decides whether an undecidable
conditional expression matters: a branch changes the flow exactly when the two
arms read different local names.

Only local names. `int("")` reads a builtin, and a builtin holds no definition
this flow tracks, so an arm that calls one is not reading anything the other
arm could be reading differently.
"""

from tree_sitter import Node

from .python_identifier_is_read import python_identifier_is_read

_NESTED_SCOPE_TYPES = frozenset({"function_definition", "class_definition", "lambda"})


def python_expression_local_read_names(
    node: Node,
    local_names: frozenset[str],
) -> frozenset[str]:
    """Return the local names this subtree reads, ignoring nested scopes."""

    found: set[str] = set()
    pending = [node]
    while pending:
        current = pending.pop()
        if current.type in _NESTED_SCOPE_TYPES and current is not node:
            continue
        if current.type in {"identifier", "keyword_identifier"}:
            if python_identifier_is_read(current) and current.text is not None:
                name = current.text.decode("utf-8", "replace")
                if name in local_names:
                    found.add(name)
            continue
        pending.extend(current.named_children)
    return frozenset(found)
