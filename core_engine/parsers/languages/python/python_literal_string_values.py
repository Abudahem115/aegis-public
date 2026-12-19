"""Collect the string literals a value can actually travel from.

Two positions only: the whole right-hand side of an assignment, and the value
of a keyword argument. Those are the two places the taint model follows a value
from, so a literal anywhere else has nothing to travel through and recording it
would add sources that can never reach a sink.

An f-string is not here. It is a formatted value rather than a constant, and
whatever it interpolates has its own provenance.
"""

from tree_sitter import Node

from ...foundation import SourceSpan
from .source_span_from_node import source_span_from_node


def python_literal_string_values(
    root: Node,
) -> tuple[tuple[Node, SourceSpan], ...]:
    """Return (node, span) for every literal a value can travel from."""

    found: list[tuple[Node, SourceSpan]] = []
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type in {"assignment", "keyword_argument"}:
            value = node.child_by_field_name("right") or node.child_by_field_name(
                "value"
            )
            if (
                value is not None
                and value.type == "string"
                and not any(
                    child.type == "interpolation" for child in value.named_children
                )
            ):
                found.append((value, source_span_from_node(value)))
        pending.extend(node.named_children)
    return tuple(found)
