"""Decide whether a decorated definition is a route handler.

A syntactic test, and that is the whole test: the decorator is a call on an
attribute named `route`, or one of the HTTP verbs Flask and its blueprints
expose as shorthand. Nothing here resolves what `app` is, because a framework's
routing convention *is* the shape of the decorator, and proving the object
would need the framework's own source in the scan root.
"""

from tree_sitter import Node

_ROUTE_DECORATOR_METHODS = frozenset(
    {"route", "get", "post", "put", "patch", "delete"}
)


def python_route_decorator_is_routing(decorated: Node) -> bool:
    """Return whether any decorator on this definition is a routing call."""

    for child in decorated.named_children:
        if child.type != "decorator" or not child.named_children:
            continue
        expression = child.named_children[0]
        if expression.type != "call":
            continue
        target = expression.child_by_field_name("function")
        if target is None or target.type != "attribute":
            continue
        method = target.child_by_field_name("attribute")
        if (
            method is not None
            and method.text is not None
            and method.text.decode("utf-8", "replace") in _ROUTE_DECORATOR_METHODS
        ):
            return True
    return False
