"""Classify one identifier occurrence as a plain store, another binding, or a read.

Every way Python binds a name that is not `name = value` counts as "other":
augmented assignment, loop targets, `as` targets, walrus, `global`/`nonlocal`,
parameters, unpacking, imports, definitions. A keyword argument's name is
counted too: it binds nothing, but refusing on it costs only a proposal.
"""

from tree_sitter import Node

_BINDING_PARENTS = frozenset(
    {
        "augmented_assignment",
        "for_statement",
        "for_in_clause",
        "as_pattern_target",
        "named_expression",
        "global_statement",
        "nonlocal_statement",
        "parameters",
        "typed_parameter",
        "default_parameter",
        "typed_default_parameter",
        "pattern_list",
        "tuple_pattern",
        "list_pattern",
        "dotted_name",
        "aliased_import",
        "keyword_argument",
        "lambda_parameters",
        "list_splat_pattern",
    }
)


def python_identifier_binding_kind(node: Node) -> str | None:
    """Return 'assignment', 'other', or None for a read."""

    parent = node.parent
    if parent is None:
        return None
    if parent.type == "assignment" and parent.child_by_field_name("left") == node:
        return "assignment"
    if parent.type in {"function_definition", "class_definition"} and parent.child_by_field_name("name") == node:
        return "other"
    if parent.type not in _BINDING_PARENTS:
        return None
    if parent.type == "keyword_argument" and parent.child_by_field_name("value") == node:
        return None
    if parent.type in {"for_statement", "for_in_clause"} and parent.child_by_field_name("left") != node:
        return None
    if parent.type == "named_expression" and parent.child_by_field_name("name") != node:
        return None
    if parent.type == "augmented_assignment" and parent.child_by_field_name("left") != node:
        return None
    return "other"
