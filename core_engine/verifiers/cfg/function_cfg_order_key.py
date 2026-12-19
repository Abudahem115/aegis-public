"""Explicit source ordering for function CFGs."""

from .function_cfg import FunctionCFG


def function_cfg_order_key(graph: FunctionCFG) -> tuple[int, int, str]:
    """Order functions by immutable source location and definition identity."""

    return graph.span.start_byte, graph.span.end_byte, graph.definition_id
