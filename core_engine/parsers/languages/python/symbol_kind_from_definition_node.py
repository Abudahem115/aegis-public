"""Map Python definition nodes to neutral symbol kinds."""

from tree_sitter import Node

from ....exceptions import ParserExecutionError
from ...ir import SymbolKind


def symbol_kind_from_definition_node(node: Node) -> SymbolKind:
    """Return the neutral kind for a supported named definition node."""

    if node.type == "function_definition":
        return SymbolKind.FUNCTION
    if node.type == "class_definition":
        return SymbolKind.CLASS
    raise ParserExecutionError(
        "Python definition query returned an unsupported node.",
        f"Node: {node.type}; byte: {node.start_byte}.",
    )
