"""Confirm that a verifier sink span owns one complete Python call node."""

from ....exceptions import SyntaxParseError
from ....parsers import SourceSpan
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....parsers.languages.python.source_span_from_node import source_span_from_node


def sink_call_node_is_exact(
    content: bytes,
    path: str,
    sink_span: SourceSpan,
) -> bool:
    """Return true only when the exact byte range is a complete call expression."""

    try:
        tree = parse_valid_python_tree(content, path, load_python_language())
    except SyntaxParseError:
        return False
    call_node = tree.root_node.descendant_for_byte_range(
        sink_span.start_byte,
        sink_span.end_byte,
    )
    return (
        call_node is not None
        and call_node.type == "call"
        and source_span_from_node(call_node) == sink_span
    )
