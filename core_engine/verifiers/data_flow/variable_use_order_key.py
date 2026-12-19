"""Explicit ordering for local variable uses."""

from .variable_use import VariableUse


def variable_use_order_key(value: VariableUse) -> tuple[int, int, str, str]:
    """Order uses by exact evaluation location and stable identity."""

    return (
        value.span.start_byte,
        value.span.end_byte,
        value.name,
        value.use_id,
    )
