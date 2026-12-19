"""Deterministic ordering for relevant parser call references."""

from ....parsers import CallReference


def python_taint_call_order_key(
    value: CallReference,
) -> tuple[int, int, tuple[str, ...]]:
    """Order static calls by source span and normalized target path."""

    return (
        value.span.start_byte,
        value.span.end_byte,
        value.target_path or (),
    )
