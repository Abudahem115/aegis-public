"""Collect every constant index read that names no element of its list.

Only lists `python_container_element_traces` reconstructed, which is the whole
of what makes this provable rather than suspected: the name is assigned once
from an empty list literal, every other mention is an `append`, a `pop` or a
constant-index read, and all of them are direct children of one block, so they
run in the order written with nothing branching between them.

Negative indices never reach here. `lst[-1]` is a `unary_operator` and not an
`integer`, which disqualifies the name from reconstruction entirely, so the
range test below has no negative case to answer.
"""

from tree_sitter import Node

from ...foundation import SourceSpan
from .python_container_element_traces import python_container_element_traces
from .source_span_from_node import source_span_from_node

_SCOPE_TYPES = frozenset({"function_definition", "lambda"})


def python_out_of_range_index_reads(
    root: Node,
) -> tuple[tuple[Node, SourceSpan, SourceSpan], ...]:
    """Return (subscript, read span, container span) per out-of-range read."""

    found: list[tuple[Node, SourceSpan, SourceSpan]] = []
    pending = [root]
    while pending:
        node = pending.pop()
        pending.extend(node.named_children)
        if node.type not in _SCOPE_TYPES:
            continue
        for trace in python_container_element_traces(node).values():
            for index, subscript in trace.reads:
                base = subscript.child_by_field_name("value")
                if base is None or 0 <= index < len(trace.elements):
                    continue
                found.append(
                    (
                        subscript,
                        source_span_from_node(subscript),
                        source_span_from_node(base),
                    )
                )
    return tuple(found)
