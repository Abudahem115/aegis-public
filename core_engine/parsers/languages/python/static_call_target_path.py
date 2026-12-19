"""Conservatively normalize a static Python call target."""

from tree_sitter import Node

from ....exceptions import ParserExecutionError
from .node_text import node_text


def static_call_target_path(node: Node, content: bytes) -> tuple[str, ...] | None:
    """Return identifier/attribute segments, or None for a dynamic expression."""

    parts: list[str] = []
    current = node
    while current.type == "attribute":
        object_node = current.child_by_field_name("object")
        attribute_node = current.child_by_field_name("attribute")
        if object_node is None or attribute_node is None:
            raise ParserExecutionError(
                "Python grammar omitted a required call-target attribute field.",
                f"Node starts at byte {current.start_byte}.",
            )
        parts.append(node_text(attribute_node, content))
        current = object_node
    if current.type != "identifier":
        return None
    parts.append(node_text(current, content))
    parts.reverse()
    return tuple(parts)
