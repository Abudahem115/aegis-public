"""Locate the exact byte span of one sink call's first positional argument."""

from ....exceptions import SyntaxParseError
from ....parsers import SourceSpan
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....parsers.languages.python.source_span_from_node import source_span_from_node


def sink_argument_node_span(
    content: bytes,
    path: str,
    sink_span: SourceSpan,
) -> SourceSpan | None:
    """Return the first non-keyword argument span of one exact call node."""

    try:
        tree = parse_valid_python_tree(content, path, load_python_language())
    except SyntaxParseError:
        return None
    call_node = tree.root_node.descendant_for_byte_range(
        sink_span.start_byte, sink_span.end_byte
    )
    if call_node is None or call_node.type != "call":
        return None
    call_span = source_span_from_node(call_node)
    if call_span != sink_span:
        return None
    arguments = call_node.child_by_field_name("arguments")
    if arguments is None:
        return None
    positional = [
        child
        for child in arguments.named_children
        if child.type != "keyword_argument"
    ]
    if len(positional) != 1:
        return None
    return source_span_from_node(positional[0])
