"""Extract the first useful language-neutral facts from Python CST."""

from tree_sitter import Node

from ....exceptions import ParserExecutionError
from ...ir import SymbolKind, TopLevelSymbol
from .node_text import node_text
from .source_span_from_node import source_span_from_node


def extract_top_level_symbols(root: Node, content: bytes) -> tuple[TopLevelSymbol, ...]:
    """Return module-level functions and classes in deterministic source order."""

    symbols: list[TopLevelSymbol] = []
    for child in root.named_children:
        declaration = child
        if child.type == "decorated_definition":
            definition = child.child_by_field_name("definition")
            if definition is None:
                raise ParserExecutionError(
                    "Python grammar omitted a required definition field.",
                    f"Node starts at byte {child.start_byte}.",
                )
            declaration = definition

        if declaration.type == "function_definition":
            kind = SymbolKind.FUNCTION
        elif declaration.type == "class_definition":
            kind = SymbolKind.CLASS
        else:
            continue

        name_node = declaration.child_by_field_name("name")
        if name_node is None:
            raise ParserExecutionError(
                "Python grammar omitted a required declaration name.",
                f"Node {declaration.type} starts at byte {declaration.start_byte}.",
            )
        name = node_text(name_node, content)
        symbols.append(
            TopLevelSymbol(
                name=name,
                kind=kind,
                span=source_span_from_node(child),
            )
        )
    return tuple(symbols)
