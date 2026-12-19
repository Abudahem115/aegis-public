"""Deterministic ordering for process-control roles."""

from .process_control_kind import ProcessControlKind


def process_control_kind_order_key(value: ProcessControlKind) -> str:
    """Order roles by their stable serialized value."""

    return value.value
