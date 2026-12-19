"""Assign a parameter binding to the function it declares."""

from tree_sitter import Node

from ....exceptions import ParserExecutionError
from ...ir import ScopeOwnership, ScopeOwnershipKind
from .make_definition_id import make_definition_id
from .node_text import node_text
from .symbol_kind_from_definition_node import symbol_kind_from_definition_node


def parameter_scope_ownership(
    parameter: Node,
    content: bytes,
) -> ScopeOwnership:
    """Return the named function scope owning a captured parameter."""

    current = parameter.parent
    while current is not None:
        if current.type == "function_definition":
            parameters = current.child_by_field_name("parameters")
            name_node = current.child_by_field_name("name")
            if parameters is None or name_node is None:
                raise ParserExecutionError(
                    "Python grammar omitted required function fields.",
                    f"Function starts at byte {current.start_byte}.",
                )
            if (
                parameters.start_byte <= parameter.start_byte
                and parameter.end_byte <= parameters.end_byte
            ):
                kind = symbol_kind_from_definition_node(current)
                return ScopeOwnership(
                    kind=ScopeOwnershipKind.DEFINITION,
                    definition_id=make_definition_id(
                        node_text(name_node, content),
                        kind,
                        current.start_byte,
                    ),
                )
        current = current.parent
    raise ParserExecutionError(
        "Python parameter has no owning named function.",
        f"Parameter starts at byte {parameter.start_byte}.",
    )
