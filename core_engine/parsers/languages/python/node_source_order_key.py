"""Deterministic source-order key for syntax nodes."""

from tree_sitter import Node


def node_source_order_key(node: Node) -> tuple[int, int, str]:
    """Sort captured nodes by their stable byte range and grammar type."""

    return node.start_byte, node.end_byte, node.type
