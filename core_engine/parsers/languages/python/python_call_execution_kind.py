"""Classify Python call expressions that are not evaluated normally."""

from tree_sitter import Node

from ...ir import CallExecutionKind


def python_call_execution_kind(
    call_node: Node,
    future_annotations: bool,
) -> CallExecutionKind:
    """Apply lazy type-expression and postponed-annotation semantics."""

    current = call_node.parent
    while current is not None:
        if current.type in {"type_alias_statement", "type_parameter"}:
            return CallExecutionKind.LAZY_TYPE_EXPRESSION
        if current.type in {
            "typed_parameter",
            "typed_default_parameter",
            "assignment",
        }:
            type_node = current.child_by_field_name("type")
            if (
                type_node is not None
                and type_node.start_byte <= call_node.start_byte
                and call_node.end_byte <= type_node.end_byte
            ):
                if future_annotations:
                    return CallExecutionKind.POSTPONED_ANNOTATION
                ancestor = current.parent
                while ancestor is not None:
                    if ancestor.type == "function_definition":
                        body = ancestor.child_by_field_name("body")
                        if (
                            body is not None
                            and body.start_byte <= call_node.start_byte
                            and call_node.end_byte <= body.end_byte
                        ):
                            return CallExecutionKind.POSTPONED_ANNOTATION
                        break
                    ancestor = ancestor.parent
        if current.type == "function_definition" and future_annotations:
            return_type = current.child_by_field_name("return_type")
            if (
                return_type is not None
                and return_type.start_byte <= call_node.start_byte
                and call_node.end_byte <= return_type.end_byte
            ):
                return CallExecutionKind.POSTPONED_ANNOTATION
        current = current.parent
    return CallExecutionKind.RUNTIME
