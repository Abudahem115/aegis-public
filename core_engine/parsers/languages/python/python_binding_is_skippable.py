"""Decide whether a construct between a binding and its function may be skipped.

Climbing stops at the owning function, and there is no scope check on the way:
the caller passes the *nearest* enclosing function, so no other definition can
lie between. A check for one would be a branch no program could take, and this
file would rather say why than carry it.
"""

from tree_sitter import Node

from .python_conditional_binding_target import (
    PYTHON_CONDITIONAL_BINDING_ANCESTORS,
)


def python_binding_is_skippable(node: Node, function: Node) -> bool:
    """Return whether a skippable construct encloses node within function."""

    current = node.parent
    while current is not None and current.id != function.id:
        if current.type in PYTHON_CONDITIONAL_BINDING_ANCESTORS:
            return True
        current = current.parent
    return False
