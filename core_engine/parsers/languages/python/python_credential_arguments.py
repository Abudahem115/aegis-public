"""Collect every credential keyword argument in one downward pass.

Split from the call extractor for the reason the other resolutions are: the
extractor must finish reading a node's coordinates before anything traverses
parents, so the spans are copied out here first.
"""

from tree_sitter import Node

from ...foundation import SourceSpan
from .python_credential_argument_target import PYTHON_CREDENTIAL_ARGUMENT_NAMES
from .source_span_from_node import source_span_from_node


def python_credential_arguments(
    root: Node,
) -> tuple[tuple[Node, SourceSpan, SourceSpan, SourceSpan], ...]:
    """Return (node, argument, name, value spans) per credential keyword."""

    found: list[tuple[Node, SourceSpan, SourceSpan, SourceSpan]] = []
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type == "keyword_argument":
            name = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
            if (
                name is not None
                and value is not None
                and name.text is not None
                and name.text.decode("utf-8", "replace").lower()
                in PYTHON_CREDENTIAL_ARGUMENT_NAMES
            ):
                found.append(
                    (
                        node,
                        source_span_from_node(node),
                        source_span_from_node(name),
                        source_span_from_node(value),
                    )
                )
        pending.extend(node.named_children)
    return tuple(found)
