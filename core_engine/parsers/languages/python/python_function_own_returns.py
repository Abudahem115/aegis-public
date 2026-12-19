"""Collect the returns a function performs itself.

A return inside a nested function, class body or lambda belongs to that scope
and not to this one. A bare `return` carries no value and is not a sink.

Spans are copied out here, before anything traverses parents, for the reason
the call extractor documents: Tree-sitter 0.26 parent traversal can invalidate
later coordinate reads from the same node.
"""

from tree_sitter import Node

from ...foundation import SourceSpan
from .source_span_from_node import source_span_from_node

_NESTED_SCOPE_TYPES = frozenset(
    {"function_definition", "class_definition", "lambda"}
)


def python_function_own_returns(
    function_node: Node,
) -> list[tuple[Node, SourceSpan, SourceSpan]]:
    """Return (return node, statement span, returned value span) per return."""

    body = function_node.child_by_field_name("body")
    if body is None:
        return []
    found: list[tuple[Node, SourceSpan, SourceSpan]] = []
    pending = list(body.named_children)
    while pending:
        node = pending.pop()
        if node.type in _NESTED_SCOPE_TYPES:
            continue
        if node.type == "return_statement":
            if len(node.named_children) == 1:
                found.append(
                    (
                        node,
                        source_span_from_node(node),
                        source_span_from_node(node.named_children[0]),
                    )
                )
            continue
        pending.extend(node.named_children)
    return found
