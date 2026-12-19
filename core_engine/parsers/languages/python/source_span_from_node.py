"""Convert Tree-sitter coordinates to the neutral span contract."""

from tree_sitter import Node

from ...foundation import SourceSpan


def source_span_from_node(node: Node) -> SourceSpan:
    """Preserve zero-based byte positions and end-exclusive coordinates."""

    # Keep Point wrappers alive while reading their fields. Chaining
    # ``node.start_point.row`` against the 0.26.0 Windows wheel can dereference
    # the temporary native wrapper after release, corrupting coordinates or
    # terminating Python with an access violation.
    start_point = node.start_point
    end_point = node.end_point
    return SourceSpan(
        start_byte=node.start_byte,
        end_byte=node.end_byte,
        start_line=start_point.row,
        start_column=start_point.column,
        end_line=end_point.row,
        end_column=end_point.column,
    )
