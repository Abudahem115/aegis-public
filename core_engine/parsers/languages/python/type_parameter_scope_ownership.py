"""Assign PEP 695 type parameters to their declaring scope."""

from tree_sitter import Node

from ....exceptions import ParserExecutionError
from ...ir import ScopeOwnership, ScopeOwnershipKind
from .make_anonymous_scope_id import make_anonymous_scope_id
from .make_definition_id import make_definition_id
from .node_text import node_text
from .symbol_kind_from_definition_node import symbol_kind_from_definition_node


def type_parameter_scope_ownership(
    type_parameter_item: Node,
    content: bytes,
) -> ScopeOwnership:
    """Own named-definition parameters precisely and aliases conservatively."""

    current = type_parameter_item.parent
    while current is not None:
        if current.type in {"function_definition", "class_definition"}:
            type_parameters = current.child_by_field_name("type_parameters")
            name_node = current.child_by_field_name("name")
            if type_parameters is None:
                current = current.parent
                continue
            if name_node is None:
                raise ParserExecutionError(
                    "Python grammar omitted PEP 695 definition fields.",
                    f"Definition starts at byte {current.start_byte}.",
                )
            if (
                type_parameters.start_byte <= type_parameter_item.start_byte
                and type_parameter_item.end_byte <= type_parameters.end_byte
            ):
                kind = symbol_kind_from_definition_node(current)
                return ScopeOwnership(
                    kind=ScopeOwnershipKind.DEFINITION,
                    definition_id=make_definition_id(
                        node_text(name_node, content),
                        kind,
                        current.start_byte,
                    ),
                    scope_id=None,
                )
        if current.type == "type_alias_statement":
            left = current.child_by_field_name("left")
            if (
                left is not None
                and left.start_byte <= type_parameter_item.start_byte
                and type_parameter_item.end_byte <= left.end_byte
            ):
                return ScopeOwnership(
                    kind=ScopeOwnershipKind.ANONYMOUS,
                    definition_id=None,
                    scope_id=make_anonymous_scope_id(
                        current.type,
                        current.start_byte,
                    ),
                )
        current = current.parent
    raise ParserExecutionError(
        "Python type parameter has no declaring construct.",
        f"Type parameter starts at byte {type_parameter_item.start_byte}.",
    )
