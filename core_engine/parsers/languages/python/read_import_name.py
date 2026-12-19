"""Read a Python import name and its optional alias."""

from tree_sitter import Node

from ....exceptions import ParserExecutionError
from .node_text import node_text


def read_import_name(node: Node, content: bytes) -> tuple[str, str | None]:
    """Normalize dotted and aliased import-name grammar nodes."""

    if node.type == "dotted_name":
        return node_text(node, content), None
    if node.type != "aliased_import":
        raise ParserExecutionError(
            "Python import query returned an unsupported name node.",
            f"Node: {node.type}; byte: {node.start_byte}.",
        )

    name_node = node.child_by_field_name("name")
    alias_node = node.child_by_field_name("alias")
    if name_node is None or alias_node is None:
        raise ParserExecutionError(
            "Python grammar omitted a required aliased-import field.",
            f"Node starts at byte {node.start_byte}.",
        )
    return node_text(name_node, content), node_text(alias_node, content)
