"""Explicit ordering for data-flow uncertainty facts."""

from .unsupported_data_flow import UnsupportedDataFlow


def unsupported_data_flow_order_key(
    value: UnsupportedDataFlow,
) -> tuple[int, int, str, str]:
    """Order uncertainty by source span and stable description."""

    return (
        value.span.start_byte,
        value.span.end_byte,
        value.syntax_kind,
        value.reason,
    )
