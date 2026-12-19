"""Deterministic ordering for copied call argument facts."""

from .python_taint_call_arguments import PythonTaintCallArguments


def python_taint_call_arguments_order_key(
    value: PythonTaintCallArguments,
) -> tuple[int, int]:
    """Order copied call facts by their exact source span."""

    return (value.call_span.start_byte, value.call_span.end_byte)
