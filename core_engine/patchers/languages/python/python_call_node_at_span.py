"""Find the call node whose span is exactly the given span."""

from tree_sitter import Node

from ....parsers import SourceSpan


def python_call_node_at_span(root: Node, span: SourceSpan) -> Node | None:
    """Return the call node covering exactly this span, or None."""

    pending = [root]
    while pending:
        node = pending.pop()
        if node.start_byte == span.start_byte and node.end_byte == span.end_byte and node.type == "call":
            return node
        if node.start_byte <= span.start_byte and span.end_byte <= node.end_byte:
            pending.extend(node.named_children)
    return None
