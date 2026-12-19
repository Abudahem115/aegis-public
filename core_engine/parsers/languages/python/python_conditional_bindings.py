"""Collect every plain-name binding a path through the function can skip.

Split from the call extractor for the reason the other resolutions are: the
extractor must finish reading a node's coordinates before anything traverses
parents, so the spans are copied out here first.

A binding qualifies when it assigns a plain name and sits under one of the
constructs the interpreter may skip, within the function that owns it. Walking
up to that function and no further is what keeps a nested definition's own
branches out of the enclosing function's answer.
"""

from tree_sitter import Node

from ...foundation import SourceSpan
from .python_binding_is_skippable import python_binding_is_skippable
from .python_enclosing_function_node import python_enclosing_function_node
from .source_span_from_node import source_span_from_node


def python_conditional_bindings(
    root: Node,
) -> tuple[tuple[Node, Node, SourceSpan, str], ...]:
    """Return (assignment, owning function, name span, name) per binding."""

    found: list[tuple[Node, Node, SourceSpan, str]] = []
    pending = [root]
    while pending:
        node = pending.pop()
        pending.extend(node.named_children)
        if node.type not in {"assignment", "augmented_assignment"}:
            continue
        target = node.child_by_field_name("left")
        if target is None or target.type != "identifier" or target.text is None:
            continue
        function = python_enclosing_function_node(node)
        if function is None:
            continue
        if not python_binding_is_skippable(node, function):
            continue
        found.append(
            (
                node,
                function,
                source_span_from_node(target),
                target.text.decode("utf-8", "replace"),
            )
        )
    return tuple(found)

