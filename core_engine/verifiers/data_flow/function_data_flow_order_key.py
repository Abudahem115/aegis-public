"""Explicit ordering for function data-flow results."""

from .function_data_flow import FunctionDataFlow


def function_data_flow_order_key(
    value: FunctionDataFlow,
) -> tuple[int, int, str]:
    """Order functions by source span and parser definition identity."""

    return value.span.start_byte, value.span.end_byte, value.definition_id
