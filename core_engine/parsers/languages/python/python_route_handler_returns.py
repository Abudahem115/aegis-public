"""Find every value a route handler returns, in one downward pass.

What makes a return worth naming is the decorator above the function. A value
returned from an ordinary function goes to its caller, which this engine
already follows. A value returned from a route handler goes into an HTTP
response body, where a browser reads it as markup -- so the return is where the
value stops being data and becomes a document.
"""

from tree_sitter import Node

from ...foundation import SourceSpan
from .python_function_own_returns import python_function_own_returns
from .python_route_decorator_is_routing import python_route_decorator_is_routing


def python_route_handler_returns(
    root: Node,
) -> tuple[tuple[Node, SourceSpan, SourceSpan], ...]:
    """Return (return node, statement span, value span) per handler return."""

    found: list[tuple[Node, SourceSpan, SourceSpan]] = []
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type == "decorated_definition" and python_route_decorator_is_routing(
            node
        ):
            definition = node.child_by_field_name("definition")
            if definition is not None and definition.type == "function_definition":
                found.extend(python_function_own_returns(definition))
        pending.extend(node.named_children)
    return tuple(found)
