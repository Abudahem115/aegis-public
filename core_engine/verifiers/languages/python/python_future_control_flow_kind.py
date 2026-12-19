"""Identify syntax deliberately outside the first Python CFG slice."""

from tree_sitter import Node


def python_future_control_flow_kind(node: Node) -> str | None:
    """Return the first source-ordered unsupported control-flow syntax kind."""

    unsupported_statement_types = {
        "match_statement",
        "try_statement",
        "with_statement",
    }
    unsupported_nested_types = {
        "await",
        "generator_expression",
        "lambda",
        "yield",
    }
    if node.type in unsupported_statement_types:
        return node.type
    pending = list(reversed(node.named_children))
    while pending:
        current = pending.pop()
        if current.type in unsupported_nested_types:
            return current.type
        pending.extend(reversed(current.named_children))
    return None
