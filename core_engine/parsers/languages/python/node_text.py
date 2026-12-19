"""Read one verified UTF-8 syntax-node slice."""

from unicodedata import normalize

from tree_sitter import Node


def node_text(node: Node, content: bytes) -> str:
    """Decode the exact byte range represented by a syntax node."""

    return normalize(
        "NFKC",
        content[node.start_byte : node.end_byte].decode("utf-8"),
    )
