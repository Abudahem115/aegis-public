"""Explicit source ordering for unsupported control-flow records."""

from .unsupported_control_flow import UnsupportedControlFlow


def unsupported_control_flow_order_key(
    value: UnsupportedControlFlow,
) -> tuple[int, int, str]:
    """Order uncertainty records by source range and syntax identity."""

    return value.span.start_byte, value.span.end_byte, value.syntax_kind
