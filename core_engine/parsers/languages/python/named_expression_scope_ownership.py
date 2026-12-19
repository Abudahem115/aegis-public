"""Apply PEP 572 ownership for assignment expressions in comprehensions."""

from tree_sitter import Node

from ...ir import ScopeOwnership
from .constants import COMPREHENSION_SCOPE_NODE_TYPES
from .scope_ownership_for_node import scope_ownership_for_node


def named_expression_scope_ownership(
    identifier: Node,
    content: bytes,
) -> ScopeOwnership:
    """Bind walrus targets outside every containing comprehension scope."""

    current = identifier.parent
    while current is not None:
        if current.type in {"lambda", "function_definition", "class_definition"}:
            return scope_ownership_for_node(identifier, content)
        if current.type in COMPREHENSION_SCOPE_NODE_TYPES:
            outermost_comprehension = current
            ancestor = current.parent
            while ancestor is not None:
                if ancestor.type in {
                    "lambda",
                    "function_definition",
                    "class_definition",
                }:
                    break
                if ancestor.type in COMPREHENSION_SCOPE_NODE_TYPES:
                    outermost_comprehension = ancestor
                ancestor = ancestor.parent
            return scope_ownership_for_node(outermost_comprehension, content)
        current = current.parent
    return scope_ownership_for_node(identifier, content)
