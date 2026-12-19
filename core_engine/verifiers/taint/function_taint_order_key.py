"""Deterministic ordering for function taint results."""

from .function_taint import FunctionTaint


def function_taint_order_key(
    value: FunctionTaint,
) -> tuple[int, int, str]:
    """Order function results by source position and stable definition ID."""

    return (
        value.span.start_byte,
        value.span.end_byte,
        value.definition_id,
    )
