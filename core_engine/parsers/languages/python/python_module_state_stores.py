"""Collect every write into imported module state in one downward pass.

Split from the call extractor for the same reason the cursor scopes were: the
extractor must finish reading a node's coordinates before anything traverses
parents, and mixing a second tree walk into that loop is how those reads go
wrong.

Each entry is the assignment span, the subscript target span, and the stored
value span -- everything the call record and the taint argument fact need,
copied out before any parent traversal happens.
"""

from tree_sitter import Node

from ...foundation import SourceSpan
from .python_import_bound_names import python_import_bound_names
from .python_module_state_store_target import python_module_state_store_target
from .source_span_from_node import source_span_from_node

_NESTED_SCOPE_TYPES = frozenset({"class_definition", "lambda"})


def python_module_state_stores(
    root: Node,
) -> tuple[tuple[Node, SourceSpan, SourceSpan, SourceSpan], ...]:
    """Return (assignment node, assignment, target, value spans) per store."""

    import_bound_names = python_import_bound_names(root)
    if not import_bound_names:
        return ()
    found: list[tuple[Node, SourceSpan, SourceSpan, SourceSpan]] = []
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type in _NESTED_SCOPE_TYPES:
            continue
        resolved = python_module_state_store_target(node, import_bound_names)
        if resolved is not None:
            target, value = resolved
            found.append(
                (
                    node,
                    source_span_from_node(node),
                    source_span_from_node(target),
                    source_span_from_node(value),
                )
            )
        pending.extend(node.named_children)
    return tuple(found)
