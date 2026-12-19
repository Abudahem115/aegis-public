"""Deterministic total ordering for taint uncertainty facts."""

from .unsupported_taint import UnsupportedTaint


def unsupported_taint_order_key(
    value: UnsupportedTaint,
) -> tuple[int, int, str, str]:
    """Order uncertainty in source order with stable semantic tie-breakers."""

    return (
        value.span.start_byte,
        value.span.end_byte,
        value.syntax_kind,
        value.reason,
    )
