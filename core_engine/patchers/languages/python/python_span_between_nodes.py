"""Build the span from the start of one node to the end of another."""

from tree_sitter import Node

from ....parsers import SourceSpan


def python_span_between_nodes(first: Node, last: Node) -> SourceSpan:
    """Return the end-exclusive span first.start .. last.end."""

    # Hold the Point wrappers while reading them; see source_span_from_node.
    start_point = first.start_point
    end_point = last.end_point
    return SourceSpan(
        start_byte=first.start_byte,
        end_byte=last.end_byte,
        start_line=start_point.row,
        start_column=start_point.column,
        end_line=end_point.row,
        end_column=end_point.column,
    )
