"""Decide whether an identifier occupies a writing rather than a reading position.

Every entry below is a place the grammar puts a name that the program does not
evaluate: an assignment target, an attribute suffix, a keyword's name, a
definition's own name, a loop target, a parameter, a `global` or `nonlocal`
declaration.

An augmented assignment's target is deliberately absent. `total += 1` reads
`total` before it writes it, which is the whole weakness when nothing bound it
first.
"""

from tree_sitter import Node

_WRITTEN_FIELDS: dict[str, tuple[str, ...]] = {
    "assignment": ("left",),
    "attribute": ("attribute",),
    "class_definition": ("name",),
    "function_definition": ("name",),
    "for_in_clause": ("left",),
    "for_statement": ("left",),
    "keyword_argument": ("name",),
}
_WRITTEN_PARENTS: frozenset[str] = frozenset(
    {
        "default_parameter",
        "global_statement",
        "keyword_separator",
        "nonlocal_statement",
        "parameters",
        "typed_default_parameter",
        "typed_parameter",
    }
)


def python_identifier_is_written(node: Node) -> bool:
    """Return whether this identifier is written, named, or attached."""

    parent = node.parent
    if parent is None:
        return True
    if parent.type in _WRITTEN_PARENTS:
        return True
    for field in _WRITTEN_FIELDS.get(parent.type, ()):
        child = parent.child_by_field_name(field)
        if child is not None and child.id == node.id:
            return True
    return False
