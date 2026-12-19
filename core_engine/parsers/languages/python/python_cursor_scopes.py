"""Byte ranges of every function, paired with the cursor names it binds.

`extract_python_calls` needs to know, for one call, which names were proven to
hold a cursor *in the function that call is in*. It cannot ask the call for its
enclosing function: parent traversal from a captured node is what the call
extractor already warns invalidates later coordinate reads on large result
sets.

So the ranges are collected in one downward pass instead, and a call is matched
to the narrowest range that contains it. A nested function shadows the one
around it, which is what "narrowest" is for -- and it matters here, because
every OWASP route handler is a function nested inside `def init(app):`.
"""

from tree_sitter import Node

from .python_cursor_names import python_cursor_names


class _ScopeOrder:
    """Widest range first, so a linear scan ends on the narrowest match."""

    @staticmethod
    def key(scope: tuple[int, int, frozenset[str]]) -> tuple[int, int]:
        return (scope[1] - scope[0], scope[0])


def python_cursor_scopes(root: Node) -> tuple[tuple[int, int, frozenset[str]], ...]:
    """Return (start, end, cursor names) per function, widest range first."""

    scopes: list[tuple[int, int, frozenset[str]]] = []
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type == "function_definition":
            names = python_cursor_names(node)
            if names:
                scopes.append((node.start_byte, node.end_byte, names))
        pending.extend(node.named_children)
    # Widest first, so a linear scan for a containing range ends on the
    # narrowest one and a nested function shadows the one around it.
    scopes.sort(key=_ScopeOrder.key, reverse=True)
    return tuple(scopes)
