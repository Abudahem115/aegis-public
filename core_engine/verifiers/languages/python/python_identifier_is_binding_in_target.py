"""Test Python target binding membership without rescanning the target."""

from tree_sitter import Node

from ....parsers.languages.python.binding_identifiers_from_target import (
    BINDING_TARGET_CONTAINER_NODE_TYPES,
)


def python_identifier_is_binding_in_target(
    node: Node,
    target: Node,
) -> bool:
    """Ascend only through target containers, making the check O(depth)."""

    current = node
    while current != target:
        parent = current.parent
        if parent is None or parent.type not in BINDING_TARGET_CONTAINER_NODE_TYPES:
            return False
        current = parent
    return True
