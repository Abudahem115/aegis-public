"""Resolve `name['key']` against a reconstructed dictionary.

The keyed twin of the indexed read the list model gets. `bar = store['keyA']`
is the value that key names, not the container, and pointing the taint fact at
it is the difference between reading a literal and reading whatever else was
written into the same dictionary under a different key.

Anything the dictionary model could not reconstruct is left alone, and the blob
model answers for it.
"""

import ast

from tree_sitter import Node


def python_keyed_container_read(
    value: Node | None,
    keyed: dict[str, dict[str, Node]],
) -> Node | None:
    """Return the value a literal-keyed read names, or None."""

    if value is None or value.type != "subscript" or not keyed:
        return None
    base = value.child_by_field_name("value")
    key_node = value.child_by_field_name("subscript")
    if (
        base is None
        or base.type != "identifier"
        or base.text is None
        or key_node is None
        or key_node.type != "string"
        or key_node.text is None
    ):
        return None
    values = keyed.get(base.text.decode("utf-8", "replace"))
    if values is None:
        return None
    try:
        key = ast.literal_eval(key_node.text.decode("utf-8"))
    except (MemoryError, RecursionError, SyntaxError, ValueError):
        return None
    return values.get(key) if isinstance(key, str) else None
