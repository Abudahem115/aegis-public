"""Find the assigned value that first holds a source call's result.

Wrapping the source call itself is the obvious edit and it is the wrong one:

    param = urllib.parse.unquote_plus(request.cookies.get(...))

Escaping inside that call escapes before the percent-decoding, so `%3C`
becomes `<` again afterwards and the repair does nothing. Worse, it *looks*
repaired, which is exactly the failure this project exists to avoid -- and the
CWE-79 slice catches it, because the definition is then assigned a decode call
rather than an escape call, and the finding persists.

So the edit targets the whole assigned value:

    param = html.escape(urllib.parse.unquote_plus(request.cookies.get(...)))

which is escaping at the point the value is first held, after every decoding
step written around it, and is the shape the slice recognises.

A source call that is not the right-hand side of a plain-name assignment has no
such value, and the caller falls back to wrapping the call.
"""

from tree_sitter import Node

from ....exceptions import AEGisBaseException
from ....parsers import SourceSpan
from ....parsers.languages.python.load_python_language import (
    load_python_language,
)
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....parsers.languages.python.source_span_from_node import (
    source_span_from_node,
)


def python_assigned_value_span(
    content: bytes,
    path: str,
    span: SourceSpan,
) -> SourceSpan | None:
    """Return the assigned value containing this span, or None."""

    try:
        tree = parse_valid_python_tree(content, path, load_python_language())
    except AEGisBaseException:
        return None
    node: Node | None = tree.root_node
    found: Node | None = None
    pending = [tree.root_node]
    while pending:
        node = pending.pop()
        if node.start_byte > span.start_byte or node.end_byte < span.end_byte:
            continue
        if node.type == "assignment":
            target = node.child_by_field_name("left")
            value = node.child_by_field_name("right")
            if (
                target is not None
                and value is not None
                and target.type == "identifier"
                and value.start_byte <= span.start_byte
                and value.end_byte >= span.end_byte
            ):
                # At most one match is possible. Python has no assignment
                # whose right-hand side is another assignment -- `x = (y :=
                # f())` is a named expression, not one -- so there is no
                # innermost-versus-outermost choice to make here, and code
                # that made one would be a preference no program can exercise.
                found = value
        pending.extend(node.named_children)
    return None if found is None else source_span_from_node(found)
