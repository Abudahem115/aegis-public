"""Collect every read of a name some path through the function never binds.

Only names `python_conditional_bindings` found, and only inside the body of the
function that binds them: a parameter, an import, a global, and a name bound
before any branch are all excluded here rather than cleared later, because a
candidate this layer cannot even state a risk about is one the slice should
never be asked about.

Which positions count as writing rather than reading is
`python_identifier_is_written`'s question, and it is asked here rather than
answered here so that the list can be read on its own.
"""

from tree_sitter import Node

from ...foundation import SourceSpan
from .python_conditional_bindings import python_conditional_bindings
from .python_enclosing_function_node import python_enclosing_function_node
from .python_identifier_is_written import python_identifier_is_written
from .source_span_from_node import source_span_from_node


def python_local_reads(root: Node) -> tuple[tuple[Node, SourceSpan], ...]:
    """Return (identifier, span) per read of a conditionally bound name."""

    bound: dict[int, set[str]] = {}
    bodies: dict[int, Node] = {}
    for _node, function, _span, name in python_conditional_bindings(root):
        bound.setdefault(function.id, set()).add(name)
        body = function.child_by_field_name("body")
        if body is not None:
            bodies[function.id] = body
    found: list[tuple[Node, SourceSpan]] = []
    pending = [root]
    while pending:
        node = pending.pop()
        pending.extend(node.named_children)
        if node.type != "identifier" or node.text is None:
            continue
        function = python_enclosing_function_node(node)
        if function is None or node.text.decode("utf-8", "replace") not in bound.get(
            function.id, ()
        ):
            continue
        body = bodies.get(function.id)
        if (
            body is None
            or node.start_byte < body.start_byte
            or node.end_byte > body.end_byte
        ):
            continue
        if python_identifier_is_written(node):
            continue
        found.append((node, source_span_from_node(node)))
    return tuple(found)

