"""Dispatch one Python statement inside the initial CFG schema."""

from tree_sitter import Node

from .python_cfg_builder_state import PythonCFGBuilderState
from .python_pending_edge import PythonPendingEdge


def build_python_statement(
    state: PythonCFGBuilderState,
    node: Node,
    incoming: tuple[PythonPendingEdge, ...],
) -> tuple[PythonPendingEdge, ...]:
    """Build supported syntax and explicitly preserve every unsupported case."""

    from .build_python_break_statement import build_python_break_statement
    from .build_python_continue_statement import build_python_continue_statement
    from .build_python_for_statement import build_python_for_statement
    from .build_python_if_statement import build_python_if_statement
    from .build_python_match_statement import build_python_match_statement
    from .build_python_raise_statement import build_python_raise_statement
    from .build_python_return_statement import build_python_return_statement
    from .build_python_simple_statement import build_python_simple_statement
    from .build_python_try_statement import build_python_try_statement
    from .build_python_while_statement import build_python_while_statement
    from .build_python_with_statement import build_python_with_statement
    from .python_future_control_flow_kind import python_future_control_flow_kind
    from .record_python_unsupported_statement import (
        record_python_unsupported_statement,
    )

    if node.type == "if_statement":
        return build_python_if_statement(state, node, incoming)
    if node.type == "while_statement":
        return build_python_while_statement(state, node, incoming)
    if node.type == "for_statement":
        return build_python_for_statement(state, node, incoming)
    if node.type == "break_statement":
        return build_python_break_statement(state, node, incoming)
    if node.type == "continue_statement":
        return build_python_continue_statement(state, node, incoming)
    if node.type == "return_statement":
        return build_python_return_statement(state, node, incoming)
    if node.type == "raise_statement":
        return build_python_raise_statement(state, node, incoming)
    if node.type == "try_statement":
        return build_python_try_statement(state, node, incoming)
    if node.type == "match_statement":
        return build_python_match_statement(state, node, incoming)
    if node.type == "with_statement":
        return build_python_with_statement(state, node, incoming)
    future_kind = python_future_control_flow_kind(node)
    if future_kind is not None:
        return record_python_unsupported_statement(
            state,
            node,
            future_kind,
            incoming,
        )
    return build_python_simple_statement(state, node, incoming)
