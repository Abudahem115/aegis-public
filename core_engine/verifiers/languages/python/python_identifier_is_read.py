"""Classify whether one Python identifier occurrence reads a runtime value."""

from tree_sitter import Node

from .python_identifier_is_binding_in_target import (
    python_identifier_is_binding_in_target,
)


def python_identifier_is_read(node: Node) -> bool:
    """Exclude bindings, labels, keyword names, and non-runtime syntax roles."""

    current = node.parent
    child = node
    while current is not None:
        if current.type in {
            "parameters",
            "global_statement",
            "nonlocal_statement",
            "import_statement",
            "import_from_statement",
            "future_import_statement",
            "dotted_name",
            "aliased_import",
            "type",
            "type_parameter",
            "type_alias_statement",
        }:
            return False
        if current.type in {"function_definition", "class_definition"}:
            if current.child_by_field_name("name") == child:
                return False
            break
        if (
            current.type == "attribute"
            and current.child_by_field_name("attribute") == child
        ):
            return False
        if (
            current.type == "keyword_argument"
            and current.child_by_field_name("name") == child
        ):
            return False
        if current.type in {"assignment", "augmented_assignment"}:
            target = current.child_by_field_name("left")
            if target is not None and python_identifier_is_binding_in_target(
                node, target
            ):
                return current.type == "augmented_assignment"
        if current.type == "for_statement":
            target = current.child_by_field_name("left")
            if target is not None and python_identifier_is_binding_in_target(
                node, target
            ):
                return False
        if (
            current.type == "named_expression"
            and current.child_by_field_name("name") == child
        ):
            return False
        child = current
        current = current.parent
    return True
