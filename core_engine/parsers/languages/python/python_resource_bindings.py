"""Collect every resource bound to a plain name in one downward pass.

Split from the call extractor for the reason the other resolutions are: the
extractor must finish reading a node's coordinates before anything traverses
parents, so the spans are copied out here first.

Only a plain-name target. `handles[k] = open(p)` puts the resource somewhere
this analysis cannot then look for a matching `close`, and reporting it without
being able to check the release would be a guess.

The value is not tested for being a call. `function` is a field only the `call`
node carries, so asking for it is the same test, and a second one no input can
tell apart from the first is not kept here.
"""

from tree_sitter import Node

from ...foundation import SourceSpan
from .python_resource_binding_target import PYTHON_RESOURCE_CONSTRUCTORS
from .source_span_from_node import source_span_from_node
from .static_call_target_path import static_call_target_path


def python_resource_bindings(
    root: Node,
    content: bytes,
) -> tuple[tuple[Node, SourceSpan, SourceSpan, SourceSpan], ...]:
    """Return (node, assignment, target, value spans) per resource binding."""

    found: list[tuple[Node, SourceSpan, SourceSpan, SourceSpan]] = []
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type == "assignment":
            target = node.child_by_field_name("left")
            value = node.child_by_field_name("right")
            if (
                target is not None
                and value is not None
                and target.type == "identifier"
            ):
                function = value.child_by_field_name("function")
                if (
                    function is not None
                    and static_call_target_path(function, content)
                    in PYTHON_RESOURCE_CONSTRUCTORS
                ):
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
