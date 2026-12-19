"""Build the structural qualified name of a Python definition."""

from tree_sitter import Node

from ....exceptions import ParserExecutionError
from .node_text import node_text


def definition_qualified_name(node: Node, content: bytes) -> str:
    """Join enclosing named definitions from outermost to innermost."""

    parts: list[str] = []
    current: Node | None = node
    while current is not None:
        if current.type in {"function_definition", "class_definition"}:
            name_node = current.child_by_field_name("name")
            if name_node is None:
                raise ParserExecutionError(
                    "Python grammar omitted a required definition name.",
                    f"Node starts at byte {current.start_byte}.",
                )
            parts.append(node_text(name_node, content))
        current = current.parent
    parts.reverse()
    return ".".join(parts)
