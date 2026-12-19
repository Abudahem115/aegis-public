"""Find the structural parent of a named Python definition."""

from tree_sitter import Node

from ....exceptions import ParserExecutionError
from .make_definition_id import make_definition_id
from .node_text import node_text
from .symbol_kind_from_definition_node import symbol_kind_from_definition_node


def parent_definition_id(node: Node, content: bytes) -> str | None:
    """Return the nearest enclosing named definition ID, if one exists."""

    current = node.parent
    while current is not None:
        if current.type in {"function_definition", "class_definition"}:
            name_node = current.child_by_field_name("name")
            if name_node is None:
                raise ParserExecutionError(
                    "Python grammar omitted a required parent definition name.",
                    f"Node starts at byte {current.start_byte}.",
                )
            name = node_text(name_node, content)
            kind = symbol_kind_from_definition_node(current)
            return make_definition_id(name, kind, current.start_byte)
        current = current.parent
    return None
