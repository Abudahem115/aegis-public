"""Find where a candidate's chain takes its value from one of these calls.

Two questions have this shape, and both are about a definition being assigned
**exactly** a call rather than an expression containing one.

The first is escaping. `bar = markupsafe.escape(param)` makes everything after
it a composition of an already-escaped value with literals, so the fragment
this candidate carries is escaped wherever it ends up.

The second is placement. `RESPONSE = make_response((RESPONSE, {'H': bar}))`
puts the value somewhere in a response that this engine cannot locate -- a
header, in the OWASP samples that do it -- so the candidate is refused rather
than reported.

"Exactly" is the whole test in both cases. `bar = markupsafe.escape(param) +
param` is an assignment whose value is a binary operator, not a call, so it is
not escaped and the candidate stays reported. Reading it as escaped because an
escape appears somewhere inside would be the mistake this file exists to
avoid.
"""

from tree_sitter import Node

from ....parsers import SourceSpan
from ....parsers.languages.python.source_span_from_node import source_span_from_node

_NESTED_SCOPE_TYPES = frozenset(
    {"function_definition", "class_definition", "lambda"}
)


def python_chain_definition_from_call(
    function_node: Node,
    definition_spans: frozenset[SourceSpan],
    call_spans: frozenset[SourceSpan],
) -> SourceSpan | None:
    """Return the span of a listed call that defines a chain value."""

    body = function_node.child_by_field_name("body")
    if body is None:
        return None
    pending = list(body.named_children)
    while pending:
        node = pending.pop()
        if node.type in _NESTED_SCOPE_TYPES:
            continue
        if node.type == "assignment":
            target = node.child_by_field_name("left")
            value = node.child_by_field_name("right")
            if target is not None and value is not None:
                value_span = source_span_from_node(value)
                if (
                    source_span_from_node(target) in definition_spans
                    and value_span in call_spans
                ):
                    return value_span
        pending.extend(node.named_children)
    return None
