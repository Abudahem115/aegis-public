"""Canonical interprocedural binding ordering."""

from .call_argument_binding import CallArgumentBinding


def call_argument_binding_order_key(
    value: CallArgumentBinding,
) -> tuple[str, int, int, int, int, str, int, str]:
    """Order bindings by caller source position and exact target identity."""

    return (
        value.caller_module_id,
        value.call_span.start_byte,
        value.call_span.end_byte,
        value.argument_span.start_byte,
        value.argument_span.end_byte,
        value.callee_module_id,
        value.parameter_position,
        value.binding_id,
    )
