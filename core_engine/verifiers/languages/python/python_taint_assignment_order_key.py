"""Deterministic ordering for copied assignment facts."""

from .python_taint_assignment import PythonTaintAssignment


def python_taint_assignment_order_key(
    value: PythonTaintAssignment,
) -> tuple[int, int, int, int]:
    """Order assignments by target and value coordinates."""

    return (
        value.target_span.start_byte,
        value.target_span.end_byte,
        value.value_span.start_byte,
        value.value_span.end_byte,
    )
