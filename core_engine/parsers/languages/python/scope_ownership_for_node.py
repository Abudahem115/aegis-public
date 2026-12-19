"""Assign conservative execution-scope ownership to a Python syntax node."""

from tree_sitter import Node

from ....exceptions import ParserExecutionError
from ...ir import ScopeOwnership, ScopeOwnershipKind
from .anonymous_scope_owns_node import anonymous_scope_owns_node
from .constants import ANONYMOUS_SCOPE_NODE_TYPES
from .make_anonymous_scope_id import make_anonymous_scope_id
from .make_definition_id import make_definition_id
from .node_text import node_text
from .symbol_kind_from_definition_node import symbol_kind_from_definition_node


def scope_ownership_for_node(node: Node, content: bytes) -> ScopeOwnership:
    """Resolve module, named, and anonymous execution-scope ownership."""

    current = node.parent
    while current is not None:
        if current.type in ANONYMOUS_SCOPE_NODE_TYPES and anonymous_scope_owns_node(
            current, node
        ):
            return ScopeOwnership(
                kind=ScopeOwnershipKind.ANONYMOUS,
                definition_id=None,
                scope_id=make_anonymous_scope_id(
                    current.type,
                    current.start_byte,
                ),
            )

        if current.type in {"function_definition", "class_definition"}:
            body_node = current.child_by_field_name("body")
            name_node = current.child_by_field_name("name")
            if body_node is None or name_node is None:
                raise ParserExecutionError(
                    "Python grammar omitted a required definition scope field.",
                    f"Node starts at byte {current.start_byte}.",
                )
            if (
                body_node.start_byte <= node.start_byte
                and node.end_byte <= body_node.end_byte
            ):
                name = node_text(name_node, content)
                kind = symbol_kind_from_definition_node(current)
                return ScopeOwnership(
                    kind=ScopeOwnershipKind.DEFINITION,
                    definition_id=make_definition_id(name, kind, current.start_byte),
                    scope_id=None,
                )
            type_parameters = current.child_by_field_name("type_parameters")
            if (
                type_parameters is not None
                and current.start_byte <= node.start_byte
                and node.end_byte <= current.end_byte
            ):
                name = node_text(name_node, content)
                kind = symbol_kind_from_definition_node(current)
                return ScopeOwnership(
                    kind=ScopeOwnershipKind.DEFINITION,
                    definition_id=make_definition_id(
                        name,
                        kind,
                        current.start_byte,
                    ),
                    scope_id=None,
                )
        current = current.parent

    return ScopeOwnership(
        kind=ScopeOwnershipKind.MODULE,
        definition_id=None,
        scope_id=None,
    )
