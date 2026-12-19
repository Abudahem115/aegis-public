"""Ignore Python comment trivia when deriving semantic child positions."""

from tree_sitter import Node


def python_non_comment_named_children(node: Node) -> tuple[Node, ...]:
    """Return source-ordered named children except the exact comment node kind.

    Use only inside the caller's live Tree-sitter session; do not store these
    native nodes in returned analysis evidence. Keywords, splats and unknown
    extras remain present for their existing explicit unsupported handling.
    """

    return tuple(child for child in node.named_children if child.type != "comment")
