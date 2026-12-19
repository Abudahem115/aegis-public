"""Parse Python bytes and reject deterministic CST syntax failures."""

from tree_sitter import Language, Parser, Tree

from ....exceptions import SyntaxParseError
from .find_first_syntax_error import find_first_syntax_error
from .source_span_from_node import source_span_from_node


def parse_valid_python_tree(
    content: bytes,
    path: str,
    language: Language,
) -> Tree:
    """Return a complete valid tree while containing native Node lifetimes."""

    tree = Parser(language).parse(content, encoding="utf8")
    root = tree.root_node
    error_node = find_first_syntax_error(root)
    if error_node is not None:
        error_span = source_span_from_node(error_node)
        details = (
            f"Path: {path}; node: {error_node.type}; "
            f"bytes: {error_span.start_byte}..{error_span.end_byte}; "
            f"line: {error_span.start_line}; column: {error_span.start_column}."
        )
        raise SyntaxParseError("Python source contains invalid syntax.", details)
    return tree
